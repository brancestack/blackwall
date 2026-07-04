package com.blackwall.audit.dto;

import java.time.Instant;
import java.util.UUID;

import com.blackwall.audit.AuditEvent;
import com.blackwall.audit.AuditEventType;

public record AuditEventResponse(
		UUID id,
		AuditEventType type,
		String actor,
		String resource,
		String action,
		String metadata,
		String previousHash,
		String eventHash,
		Instant createdAt) {

	public static AuditEventResponse from(AuditEvent event) {
		return new AuditEventResponse(
				event.getId(),
				event.getType(),
				event.getActor(),
				event.getResource(),
				event.getAction(),
				event.getMetadata(),
				event.getPreviousHash(),
				event.getEventHash(),
				event.getCreatedAt());
	}
}
