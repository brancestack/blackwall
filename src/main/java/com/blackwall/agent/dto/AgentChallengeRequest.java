package com.blackwall.agent.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record AgentChallengeRequest(
		@NotBlank
		@Size(max = 120)
		String code,

		@NotBlank
		@Size(max = 120)
		String clientSecret) {
}
