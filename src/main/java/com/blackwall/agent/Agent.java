package com.blackwall.agent;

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
@Table(name = "agents")
public class Agent {

	@Id
	@GeneratedValue(strategy = GenerationType.UUID)
	private UUID id;

	@Column(nullable = false, unique = true, length = 120)
	private String code;

	@Column(nullable = false, length = 120)
	private String name;

	@Column(nullable = false, length = 120)
	private String ownerEmail;

	@Column(nullable = false, length = 128)
	private String fingerprintHash;

	@Column(nullable = false)
	private String clientSecretHash;

	@Column(length = 80)
	private String agentVersion;

	@Column(length = 80)
	private String environment;

	@Enumerated(EnumType.STRING)
	@Column(nullable = false, length = 40)
	private AgentStatus status = AgentStatus.ACTIVE;

	@Column(nullable = false)
	private int trustScore = 100;

	@Column(nullable = false)
	private int riskScore = 0;

	@Column(nullable = false)
	private int securityVersion = 0;

	private Instant lastHeartbeatAt;

	@Column(nullable = false, updatable = false)
	private Instant createdAt = Instant.now();

	protected Agent() {
	}

	public Agent(String code, String name, String ownerEmail, String fingerprintHash, String clientSecretHash) {
		this.code = code;
		this.name = name;
		this.ownerEmail = ownerEmail;
		this.fingerprintHash = fingerprintHash;
		this.clientSecretHash = clientSecretHash;
	}

	public void acceptHeartbeat(String agentVersion, String environment) {
		this.agentVersion = agentVersion;
		this.environment = environment;
		this.lastHeartbeatAt = Instant.now();
		if (this.status == AgentStatus.SUSPICIOUS) {
			this.status = AgentStatus.ACTIVE;
		}
	}

	public void quarantine() {
		this.status = AgentStatus.QUARANTINED;
		this.trustScore = 0;
		this.riskScore = Math.max(this.riskScore, 100);
		revokeTokens();
	}

	public void revoke() {
		this.status = AgentStatus.REVOKED;
		this.trustScore = 0;
		this.riskScore = Math.max(this.riskScore, 100);
		revokeTokens();
	}

	public void revokeTokens() {
		this.securityVersion++;
	}

	public void clearSuspicion() {
		this.status = AgentStatus.ACTIVE;
		this.riskScore = 0;
		this.trustScore = 100;
	}

	public void increaseRisk(int points) {
		this.riskScore = Math.min(100, this.riskScore + points);
		this.trustScore = Math.max(0, 100 - this.riskScore);
		if (this.riskScore >= 50 && this.status == AgentStatus.ACTIVE) {
			this.status = AgentStatus.SUSPICIOUS;
		}
	}

	public boolean shouldAutoQuarantine() {
		return this.riskScore >= 100 && this.status != AgentStatus.QUARANTINED && this.status != AgentStatus.REVOKED;
	}

	public UUID getId() {
		return id;
	}

	public String getCode() {
		return code;
	}

	public String getName() {
		return name;
	}

	public String getOwnerEmail() {
		return ownerEmail;
	}

	public String getFingerprintHash() {
		return fingerprintHash;
	}

	public String getClientSecretHash() {
		return clientSecretHash;
	}

	public String getAgentVersion() {
		return agentVersion;
	}

	public String getEnvironment() {
		return environment;
	}

	public AgentStatus getStatus() {
		return status;
	}

	public int getTrustScore() {
		return trustScore;
	}

	public int getRiskScore() {
		return riskScore;
	}

	public int getSecurityVersion() {
		return securityVersion;
	}

	public Instant getLastHeartbeatAt() {
		return lastHeartbeatAt;
	}

	public Instant getCreatedAt() {
		return createdAt;
	}
}
