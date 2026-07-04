package com.blackwall.agent;

import java.util.List;
import java.util.UUID;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.blackwall.agent.dto.AgentHeartbeatRequest;
import com.blackwall.agent.dto.AgentIncidentResponse;
import com.blackwall.agent.dto.AgentRiskEventResponse;
import com.blackwall.agent.dto.AgentRiskResponse;
import com.blackwall.agent.dto.CreateAgentRequest;
import com.blackwall.agent.dto.ReviewAgentIncidentRequest;
import com.blackwall.audit.AuditEventRepository;
import com.blackwall.audit.AuditEventType;
import com.blackwall.audit.AuditService;
import com.blackwall.common.exception.UnauthorizedException;

@Service
public class AgentService {

	private final AgentRepository agentRepository;
	private final AuditEventRepository auditEventRepository;
	private final AuditService auditService;
	private final PasswordEncoder passwordEncoder;
	private final AgentRiskService agentRiskService;
	private final AgentFingerprintService agentFingerprintService;
	private final AgentTokenRevocationAuditService agentTokenRevocationAuditService;
	private final AgentChallengeService agentChallengeService;
	private final AgentIncidentService agentIncidentService;

	public AgentService(
			AgentRepository agentRepository,
			AuditEventRepository auditEventRepository,
			AuditService auditService,
			PasswordEncoder passwordEncoder,
			AgentRiskService agentRiskService,
			AgentFingerprintService agentFingerprintService,
			AgentTokenRevocationAuditService agentTokenRevocationAuditService,
			AgentChallengeService agentChallengeService,
			AgentIncidentService agentIncidentService) {
		this.agentRepository = agentRepository;
		this.auditEventRepository = auditEventRepository;
		this.auditService = auditService;
		this.passwordEncoder = passwordEncoder;
		this.agentRiskService = agentRiskService;
		this.agentFingerprintService = agentFingerprintService;
		this.agentTokenRevocationAuditService = agentTokenRevocationAuditService;
		this.agentChallengeService = agentChallengeService;
		this.agentIncidentService = agentIncidentService;
	}

	@Transactional
	public Agent create(CreateAgentRequest request) {
		String code = normalizeCode(request.code());

		if (agentRepository.existsByCode(code)) {
			throw new IllegalArgumentException("Agent code already registered");
		}

		Agent agent = new Agent(
				code,
				request.name().trim(),
				request.ownerEmail().trim().toLowerCase(),
				agentFingerprintService.calculate(request.fingerprint()),
				passwordEncoder.encode(request.clientSecret()));
		Agent savedAgent = agentRepository.save(agent);

		auditService.record(
				AuditEventType.AGENT_CREATED,
				savedAgent.getOwnerEmail(),
				"AGENT",
				"CREATE",
				"{\"agentId\":\"%s\",\"code\":\"%s\"}".formatted(savedAgent.getId(), savedAgent.getCode()));

		return savedAgent;
	}

	@Transactional(readOnly = true)
	public List<Agent> findAll() {
		return agentRepository.findAll();
	}

	@Transactional(readOnly = true)
	public AgentRiskResponse risk(UUID id) {
		Agent agent = findById(id);
		List<AgentRiskEventResponse> recentEvents = auditEventRepository.findTop10ByActorOrderByCreatedAtDesc(agent.getCode())
				.stream()
				.map(AgentRiskEventResponse::from)
				.toList();

		return AgentRiskResponse.from(agent, recentEvents);
	}

	@Transactional(readOnly = true)
	public List<AgentIncidentResponse> incidents() {
		return agentIncidentService.findLatest()
				.stream()
				.map(AgentIncidentResponse::from)
				.toList();
	}

	@Transactional(readOnly = true)
	public List<AgentIncidentResponse> incidents(UUID id) {
		Agent agent = findById(id);
		return agentIncidentService.findByAgent(agent)
				.stream()
				.map(AgentIncidentResponse::from)
				.toList();
	}

	@Transactional(noRollbackFor = UnauthorizedException.class)
	public Agent heartbeat(UUID id, AgentHeartbeatRequest request) {
		Agent agent = findById(id);

		if (agent.getStatus() == AgentStatus.QUARANTINED || agent.getStatus() == AgentStatus.REVOKED) {
			agentRiskService.increaseRisk(agent, AgentRiskService.HEARTBEAT_REJECTED_POINTS, "Heartbeat rejected for contained agent");
			auditService.record(
					AuditEventType.AGENT_HEARTBEAT_REJECTED,
					agent.getCode(),
					"AGENT",
					"HEARTBEAT",
					"{\"agentId\":\"%s\",\"status\":\"%s\"}".formatted(agent.getId(), agent.getStatus()));
			return agent;
		}

		agentChallengeService.validateAndConsume(agent, request.challengeId(), request.challengeResponse());

		String fingerprintHash = agentFingerprintService.calculate(request.fingerprint());
		if (!agent.getFingerprintHash().equals(fingerprintHash)) {
			agentRiskService.increaseRisk(agent, AgentRiskService.FINGERPRINT_MISMATCH_POINTS, "Fingerprint mismatch");
			auditService.record(
					AuditEventType.AGENT_FINGERPRINT_MISMATCH,
					agent.getCode(),
					"AGENT",
					"HEARTBEAT",
					"{\"agentId\":\"%s\",\"status\":\"%s\"}".formatted(agent.getId(), agent.getStatus()));
			return agent;
		}

		agent.acceptHeartbeat(request.fingerprint().agentVersion().trim(), request.fingerprint().environment().trim());
		auditService.record(
				AuditEventType.AGENT_HEARTBEAT_ACCEPTED,
				agent.getCode(),
				"AGENT",
				"HEARTBEAT",
				"{\"agentId\":\"%s\",\"status\":\"%s\"}".formatted(agent.getId(), agent.getStatus()));

		return agent;
	}

	@Transactional
	public Agent quarantine(UUID id) {
		Agent agent = findById(id);
		agent.quarantine();
		agentTokenRevocationAuditService.record(agent, "MANUAL_QUARANTINE", "Admin quarantined agent");
		auditService.record(
				AuditEventType.AGENT_CONTAINMENT_ENFORCED,
				agent.getCode(),
				"AGENT",
				"CONTAIN",
				"{\"agentId\":\"%s\",\"status\":\"%s\",\"riskScore\":%d,\"securityVersion\":%d,\"reason\":\"%s\",\"actions\":[\"QUARANTINE\",\"REVOKE_TOKENS\",\"DENY_AGENT_POLICIES\"]}".formatted(
						agent.getId(),
						agent.getStatus(),
						agent.getRiskScore(),
						agent.getSecurityVersion(),
						"Admin quarantined agent"));

		auditService.record(
				AuditEventType.AGENT_QUARANTINED,
				agent.getCode(),
				"AGENT",
				"QUARANTINE",
				"{\"agentId\":\"%s\"}".formatted(agent.getId()));

		return agent;
	}

	@Transactional
	public Agent revoke(UUID id) {
		Agent agent = findById(id);
		agent.revoke();
		agentTokenRevocationAuditService.record(agent, "MANUAL_REVOKE", "Admin revoked agent");
		auditService.record(
				AuditEventType.AGENT_CONTAINMENT_ENFORCED,
				agent.getCode(),
				"AGENT",
				"CONTAIN",
				"{\"agentId\":\"%s\",\"status\":\"%s\",\"riskScore\":%d,\"securityVersion\":%d,\"reason\":\"%s\",\"actions\":[\"REVOKE_AGENT\",\"REVOKE_TOKENS\",\"DENY_AGENT_POLICIES\"]}".formatted(
						agent.getId(),
						agent.getStatus(),
						agent.getRiskScore(),
						agent.getSecurityVersion(),
						"Admin revoked agent"));

		auditService.record(
				AuditEventType.AGENT_REVOKED,
				agent.getCode(),
				"AGENT",
				"REVOKE",
				"{\"agentId\":\"%s\"}".formatted(agent.getId()));

		return agent;
	}

	@Transactional
	public Agent revokeTokens(UUID id) {
		Agent agent = findById(id);
		agent.revokeTokens();
		agentTokenRevocationAuditService.record(agent, "MANUAL_TOKEN_REVOCATION", "Admin revoked current agent tokens");

		return agent;
	}

	@Transactional
	public Agent confirmCompromise(UUID id, String reviewer, ReviewAgentIncidentRequest request) {
		Agent agent = findById(id);
		agent.quarantine();
		agentIncidentService.confirm(agent, reviewer, request.notes(), "Admin confirmed compromise");
		agentTokenRevocationAuditService.record(agent, "MANUAL_COMPROMISE_CONFIRMATION", "Admin confirmed compromise");
		auditService.record(
				AuditEventType.AGENT_CONTAINMENT_ENFORCED,
				agent.getCode(),
				"AGENT",
				"CONTAIN",
				"{\"agentId\":\"%s\",\"status\":\"%s\",\"riskScore\":%d,\"securityVersion\":%d,\"reason\":\"%s\",\"actions\":[\"QUARANTINE\",\"REVOKE_TOKENS\",\"DENY_AGENT_POLICIES\"]}".formatted(
						agent.getId(),
						agent.getStatus(),
						agent.getRiskScore(),
						agent.getSecurityVersion(),
						"Admin confirmed compromise"));
		auditService.record(
				AuditEventType.AGENT_QUARANTINED,
				agent.getCode(),
				"AGENT",
				"QUARANTINE",
				"{\"agentId\":\"%s\",\"reason\":\"%s\"}".formatted(agent.getId(), "Admin confirmed compromise"));

		return agent;
	}

	@Transactional
	public Agent clearSuspicion(UUID id, String reviewer, ReviewAgentIncidentRequest request) {
		Agent agent = findById(id);
		if (agent.getStatus() != AgentStatus.SUSPICIOUS) {
			throw new IllegalArgumentException("Only suspicious agents can be cleared");
		}
		agent.clearSuspicion();
		agentIncidentService.falsePositive(agent, reviewer, request.notes());
		return agent;
	}

	@Transactional
	public AgentIncidentResponse resolveIncident(UUID id, String reviewer, ReviewAgentIncidentRequest request) {
		Agent agent = findById(id);
		return AgentIncidentResponse.from(agentIncidentService.resolve(agent, reviewer, request.notes()));
	}

	private Agent findById(UUID id) {
		return agentRepository.findById(id)
				.orElseThrow(() -> new IllegalArgumentException("Agent not found"));
	}

	private String normalizeCode(String code) {
		return code.trim().toLowerCase();
	}
}
