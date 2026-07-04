package com.blackwall.agent;

import java.util.List;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.blackwall.audit.AuditEventType;
import com.blackwall.audit.AuditService;

@Service
public class AgentIncidentService {

	private final AgentIncidentCaseRepository incidentRepository;
	private final AuditService auditService;

	public AgentIncidentService(AgentIncidentCaseRepository incidentRepository, AuditService auditService) {
		this.incidentRepository = incidentRepository;
		this.auditService = auditService;
	}

	@Transactional(readOnly = true)
	public List<AgentIncidentCase> findLatest() {
		return incidentRepository.findTop20ByOrderByOpenedAtDesc();
	}

	@Transactional(readOnly = true)
	public List<AgentIncidentCase> findByAgent(Agent agent) {
		return incidentRepository.findByAgentIdOrderByOpenedAtDesc(agent.getId());
	}

	@Transactional
	public AgentIncidentCase openIfAbsent(Agent agent, String reason) {
		return incidentRepository.findFirstByAgentIdAndStatusOrderByOpenedAtDesc(agent.getId(), AgentIncidentStatus.OPEN)
				.orElseGet(() -> open(agent, reason));
	}

	@Transactional
	public AgentIncidentCase confirm(Agent agent, String reviewer, String notes, String reason) {
		AgentIncidentCase incident = incidentRepository.findFirstByAgentIdAndStatusOrderByOpenedAtDesc(agent.getId(), AgentIncidentStatus.OPEN)
				.orElseGet(() -> open(agent, reason));
		incident.confirm(reviewer, normalizeNotes(notes));
		auditService.record(
				AuditEventType.AGENT_INCIDENT_CONFIRMED,
				agent.getCode(),
				"AGENT",
				"CONFIRM_COMPROMISE",
				"{\"agentId\":\"%s\",\"incidentId\":\"%s\",\"reviewer\":\"%s\",\"reason\":\"%s\"}".formatted(
						agent.getId(),
						incident.getId(),
						reviewer,
						reason));
		return incident;
	}

	@Transactional
	public AgentIncidentCase falsePositive(Agent agent, String reviewer, String notes) {
		AgentIncidentCase incident = incidentRepository.findFirstByAgentIdAndStatusOrderByOpenedAtDesc(agent.getId(), AgentIncidentStatus.OPEN)
				.orElseGet(() -> open(agent, "Manual false-positive review"));
		incident.markFalsePositive(reviewer, normalizeNotes(notes));
		auditService.record(
				AuditEventType.AGENT_INCIDENT_FALSE_POSITIVE,
				agent.getCode(),
				"AGENT",
				"CLEAR_SUSPICION",
				"{\"agentId\":\"%s\",\"incidentId\":\"%s\",\"reviewer\":\"%s\"}".formatted(
						agent.getId(),
						incident.getId(),
						reviewer));
		return incident;
	}

	@Transactional
	public AgentIncidentCase resolve(Agent agent, String reviewer, String notes) {
		AgentIncidentCase incident = incidentRepository.findFirstByAgentIdAndStatusInOrderByOpenedAtDesc(
				agent.getId(),
				List.of(AgentIncidentStatus.CONFIRMED, AgentIncidentStatus.FALSE_POSITIVE))
				.orElseThrow(() -> new IllegalArgumentException("No confirmed or false-positive incident to resolve"));
		incident.resolve(reviewer, normalizeNotes(notes));
		auditService.record(
				AuditEventType.AGENT_INCIDENT_RESOLVED,
				agent.getCode(),
				"AGENT",
				"RESOLVE_INCIDENT",
				"{\"agentId\":\"%s\",\"incidentId\":\"%s\",\"reviewer\":\"%s\"}".formatted(
						agent.getId(),
						incident.getId(),
						reviewer));
		return incident;
	}

	private AgentIncidentCase open(Agent agent, String reason) {
		AgentIncidentCase incident = incidentRepository.save(new AgentIncidentCase(agent, reason));
		auditService.record(
				AuditEventType.AGENT_INCIDENT_OPENED,
				agent.getCode(),
				"AGENT",
				"OPEN_INCIDENT",
				"{\"agentId\":\"%s\",\"incidentId\":\"%s\",\"reason\":\"%s\"}".formatted(
						agent.getId(),
						incident.getId(),
						reason));
		return incident;
	}

	private String normalizeNotes(String notes) {
		return notes == null ? null : notes.trim();
	}
}
