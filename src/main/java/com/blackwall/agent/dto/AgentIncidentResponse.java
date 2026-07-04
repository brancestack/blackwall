package com.blackwall.agent.dto;

import java.time.Instant;
import java.util.UUID;

import com.blackwall.agent.AgentIncidentCase;
import com.blackwall.agent.AgentIncidentStatus;

public record AgentIncidentResponse(
		UUID id,
		UUID agentId,
		String agentCode,
		AgentIncidentStatus status,
		String reason,
		String reviewer,
		String notes,
		Instant openedAt,
		Instant confirmedAt,
		Instant clearedAt,
		Instant resolvedAt) {

	public static AgentIncidentResponse from(AgentIncidentCase incident) {
		return new AgentIncidentResponse(
				incident.getId(),
				incident.getAgent().getId(),
				incident.getAgent().getCode(),
				incident.getStatus(),
				incident.getReason(),
				incident.getReviewer(),
				incident.getNotes(),
				incident.getOpenedAt(),
				incident.getConfirmedAt(),
				incident.getClearedAt(),
				incident.getResolvedAt());
	}
}
