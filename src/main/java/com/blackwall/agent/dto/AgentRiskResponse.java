package com.blackwall.agent.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import com.blackwall.agent.Agent;
import com.blackwall.agent.AgentStatus;

public record AgentRiskResponse(
		UUID id,
		String code,
		AgentStatus status,
		int riskScore,
		int trustScore,
		Instant lastHeartbeatAt,
		List<AgentRiskEventResponse> recentEvents) {

	public static AgentRiskResponse from(Agent agent, List<AgentRiskEventResponse> recentEvents) {
		return new AgentRiskResponse(
				agent.getId(),
				agent.getCode(),
				agent.getStatus(),
				agent.getRiskScore(),
				agent.getTrustScore(),
				agent.getLastHeartbeatAt(),
				recentEvents);
	}
}
