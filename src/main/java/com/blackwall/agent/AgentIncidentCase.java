package com.blackwall.agent;

import java.time.Instant;
import java.util.UUID;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

@Entity
@Table(name = "agent_incident_cases")
public class AgentIncidentCase {

	@Id
	@GeneratedValue(strategy = GenerationType.UUID)
	private UUID id;

	@ManyToOne(fetch = FetchType.LAZY, optional = false)
	@JoinColumn(name = "agent_id", nullable = false)
	private Agent agent;

	@Enumerated(EnumType.STRING)
	@Column(nullable = false, length = 40)
	private AgentIncidentStatus status = AgentIncidentStatus.OPEN;

	@Column(nullable = false, length = 240)
	private String reason;

	@Column(length = 160)
	private String reviewer;

	@Column(columnDefinition = "text")
	private String notes;

	@Column(nullable = false, updatable = false)
	private Instant openedAt = Instant.now();

	private Instant confirmedAt;
	private Instant clearedAt;
	private Instant resolvedAt;

	protected AgentIncidentCase() {
	}

	public AgentIncidentCase(Agent agent, String reason) {
		this.agent = agent;
		this.reason = reason;
	}

	public void confirm(String reviewer, String notes) {
		this.status = AgentIncidentStatus.CONFIRMED;
		this.reviewer = reviewer;
		this.notes = notes;
		this.confirmedAt = Instant.now();
	}

	public void markFalsePositive(String reviewer, String notes) {
		this.status = AgentIncidentStatus.FALSE_POSITIVE;
		this.reviewer = reviewer;
		this.notes = notes;
		this.clearedAt = Instant.now();
	}

	public void resolve(String reviewer, String notes) {
		this.status = AgentIncidentStatus.RESOLVED;
		this.reviewer = reviewer;
		this.notes = notes;
		this.resolvedAt = Instant.now();
	}

	public UUID getId() {
		return id;
	}

	public Agent getAgent() {
		return agent;
	}

	public AgentIncidentStatus getStatus() {
		return status;
	}

	public String getReason() {
		return reason;
	}

	public String getReviewer() {
		return reviewer;
	}

	public String getNotes() {
		return notes;
	}

	public Instant getOpenedAt() {
		return openedAt;
	}

	public Instant getConfirmedAt() {
		return confirmedAt;
	}

	public Instant getClearedAt() {
		return clearedAt;
	}

	public Instant getResolvedAt() {
		return resolvedAt;
	}
}
