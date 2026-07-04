package com.blackwall.agent.dto;

import java.time.Instant;

import com.blackwall.audit.AuditEvent;
import com.blackwall.audit.AuditEventType;

public record AgentRiskEventResponse(
		AuditEventType type,
		String resource,
		String action,
		String metadata,
		Instant createdAt) {

	public static AgentRiskEventResponse from(AuditEvent event) {
		return new AgentRiskEventResponse(
				event.getType(),
				event.getResource(),
				event.getAction(),
				event.getMetadata(),
				event.getCreatedAt());
	}
}
