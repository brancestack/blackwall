package com.blackwall.agent;

import org.springframework.stereotype.Service;

import com.blackwall.audit.AuditEventType;
import com.blackwall.audit.AuditService;

@Service
public class AgentRiskService {

	public static final int POLICY_DENIED_POINTS = 20;
	public static final int HEARTBEAT_REJECTED_POINTS = 30;
	public static final int CHALLENGE_REJECTED_POINTS = 25;
	public static final int CRITICAL_CHALLENGE_REJECTED_POINTS = 60;
	public static final int FINGERPRINT_MISMATCH_POINTS = 70;

	private final AuditService auditService;
	private final AgentTokenRevocationAuditService agentTokenRevocationAuditService;
	private final AgentIncidentService agentIncidentService;

	public AgentRiskService(
			AuditService auditService,
			AgentTokenRevocationAuditService agentTokenRevocationAuditService,
			AgentIncidentService agentIncidentService) {
		this.auditService = auditService;
		this.agentTokenRevocationAuditService = agentTokenRevocationAuditService;
		this.agentIncidentService = agentIncidentService;
	}

	public void increaseRisk(Agent agent, int points, String reason) {
		AgentStatus previousStatus = agent.getStatus();
		agent.increaseRisk(points);

		auditService.record(
				AuditEventType.AGENT_RISK_INCREASED,
				agent.getCode(),
				"AGENT",
				"RISK",
				"{\"agentId\":\"%s\",\"points\":%d,\"riskScore\":%d,\"trustScore\":%d,\"reason\":\"%s\"}".formatted(
						agent.getId(),
						points,
						agent.getRiskScore(),
						agent.getTrustScore(),
						reason));

		if (previousStatus == AgentStatus.ACTIVE && agent.getStatus() == AgentStatus.SUSPICIOUS) {
			agentIncidentService.openIfAbsent(agent, reason);
			auditService.record(
					AuditEventType.AGENT_COMPROMISE_SUSPECTED,
					agent.getCode(),
					"AGENT",
					"INVESTIGATE",
					"{\"agentId\":\"%s\",\"riskScore\":%d,\"trustScore\":%d,\"reason\":\"%s\",\"requiredConfirmation\":[\"RETRY_CHALLENGE\",\"VERIFY_FINGERPRINT\",\"REVIEW_RECENT_POLICY_DENIALS\"]}".formatted(
							agent.getId(),
							agent.getRiskScore(),
							agent.getTrustScore(),
							reason));
		}

		if (agent.shouldAutoQuarantine()) {
			agent.quarantine();
			agentIncidentService.confirm(agent, "BLACKWALL_AUTO", null, reason);
			agentTokenRevocationAuditService.record(agent, "AUTO_QUARANTINE", reason);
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
							reason));
			auditService.record(
					AuditEventType.AGENT_AUTO_QUARANTINED,
					agent.getCode(),
					"AGENT",
					"QUARANTINE",
					"{\"agentId\":\"%s\",\"riskScore\":%d,\"reason\":\"%s\"}".formatted(
							agent.getId(),
							agent.getRiskScore(),
							reason));
		}
	}
}
