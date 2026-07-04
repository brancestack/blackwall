package com.blackwall.audit;

import java.time.Instant;
import java.util.UUID;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "audit_events")
public class AuditEvent {

	@Id
	@GeneratedValue(strategy = GenerationType.UUID)
	private UUID id;

	@Enumerated(EnumType.STRING)
	@Column(nullable = false, length = 80)
	private AuditEventType type;

	@Column(nullable = false, length = 160)
	private String actor;

	@Column(nullable = false, length = 120)
	private String resource;

	@Column(nullable = false, length = 80)
	private String action;

	@Column(nullable = false, columnDefinition = "text")
	private String metadata;

	@Column(nullable = false, length = 128)
	private String previousHash;

	@Column(nullable = false, unique = true, length = 128)
	private String eventHash;

	@Column(nullable = false, updatable = false)
	private Instant createdAt = Instant.now();

	protected AuditEvent() {
	}

	public AuditEvent(
			AuditEventType type,
			String actor,
			String resource,
			String action,
			String metadata,
			String previousHash,
			String eventHash) {
		this.type = type;
		this.actor = actor;
		this.resource = resource;
		this.action = action;
		this.metadata = metadata;
		this.previousHash = previousHash;
		this.eventHash = eventHash;
	}

	public UUID getId() {
		return id;
	}

	public AuditEventType getType() {
		return type;
	}

	public String getActor() {
		return actor;
	}

	public String getResource() {
		return resource;
	}

	public String getAction() {
		return action;
	}

	public String getMetadata() {
		return metadata;
	}

	public String getPreviousHash() {
		return previousHash;
	}

	public String getEventHash() {
		return eventHash;
	}

	public Instant getCreatedAt() {
		return createdAt;
	}
}
