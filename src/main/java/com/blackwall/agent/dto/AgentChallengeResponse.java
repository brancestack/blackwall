package com.blackwall.agent.dto;

import java.time.Instant;
import java.util.UUID;

public record AgentChallengeResponse(
		UUID challengeId,
		String challenge,
		Instant expiresAt) {
}
