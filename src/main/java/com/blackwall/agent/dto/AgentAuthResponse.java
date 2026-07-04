package com.blackwall.agent.dto;

public record AgentAuthResponse(
		String tokenType,
		String accessToken,
		AgentResponse agent) {
}
