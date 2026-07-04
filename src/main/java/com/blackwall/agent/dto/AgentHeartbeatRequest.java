package com.blackwall.agent.dto;

import java.util.UUID;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record AgentHeartbeatRequest(
		@NotNull
		UUID challengeId,

		@NotBlank
		@Size(max = 256)
		String challengeResponse,

		@Valid
		@NotNull
		AgentFingerprintPayload fingerprint) {
}
