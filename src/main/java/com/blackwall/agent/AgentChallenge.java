package com.blackwall.agent;

import java.time.Instant;
import java.util.UUID;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

@Entity
@Table(name = "agent_challenges")
public class AgentChallenge {

	@Id
	@GeneratedValue(strategy = GenerationType.UUID)
	private UUID id;

	@ManyToOne(fetch = FetchType.LAZY, optional = false)
	@JoinColumn(name = "agent_id", nullable = false)
	private Agent agent;

	@Column(nullable = false, length = 128)
	private String challengeHash;

	@Column(nullable = false)
	private Instant expiresAt;

	private Instant usedAt;

	@Column(nullable = false, updatable = false)
	private Instant createdAt = Instant.now();

	protected AgentChallenge() {
	}

	public AgentChallenge(Agent agent, String challengeHash, Instant expiresAt) {
		this.agent = agent;
		this.challengeHash = challengeHash;
		this.expiresAt = expiresAt;
	}

	public boolean isUsable(Instant now) {
		return usedAt == null && expiresAt.isAfter(now);
	}

	public void use() {
		this.usedAt = Instant.now();
	}

	public UUID getId() {
		return id;
	}

	public Agent getAgent() {
		return agent;
	}

	public String getChallengeHash() {
		return challengeHash;
	}

	public Instant getExpiresAt() {
		return expiresAt;
	}

	public Instant getUsedAt() {
		return usedAt;
	}

	public Instant getCreatedAt() {
		return createdAt;
	}
}
