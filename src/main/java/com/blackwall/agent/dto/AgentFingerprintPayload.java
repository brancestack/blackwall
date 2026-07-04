package com.blackwall.agent.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AgentFingerprintPayload(
		@NotBlank
		@Size(max = 80)
		String agentVersion,

		@NotBlank
		@Size(max = 80)
		String environment,

		@NotBlank
		@Size(max = 120)
		String runtimeId,

		@NotBlank
		@Size(min = 16, max = 128)
		String configHash) {
}
