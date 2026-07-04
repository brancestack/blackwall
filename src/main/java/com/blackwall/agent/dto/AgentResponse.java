package com.blackwall.agent.dto;

import java.time.Instant;
import java.util.UUID;

import com.blackwall.agent.Agent;
import com.blackwall.agent.AgentStatus;

public record AgentResponse(
		UUID id,
		String code,
		String name,
		String ownerEmail,
		String fingerprintHash,
		String agentVersion,
		String environment,
		AgentStatus status,
		int trustScore,
		int riskScore,
		int securityVersion,
		Instant lastHeartbeatAt,
		Instant createdAt) {

	public static AgentResponse from(Agent agent) {
		return new AgentResponse(
				agent.getId(),
				agent.getCode(),
				agent.getName(),
				agent.getOwnerEmail(),
				agent.getFingerprintHash(),
				agent.getAgentVersion(),
				agent.getEnvironment(),
				agent.getStatus(),
				agent.getTrustScore(),
				agent.getRiskScore(),
				agent.getSecurityVersion(),
				agent.getLastHeartbeatAt(),
				agent.getCreatedAt());
	}
}
