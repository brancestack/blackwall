package com.blackwall.agent.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import jakarta.validation.Valid;

public record CreateAgentRequest(
		@NotBlank
		@Size(max = 120)
		String code,

		@NotBlank
		@Size(max = 120)
		String name,

		@NotBlank
		@Email
		@Size(max = 120)
		String ownerEmail,

		@Valid
		@NotNull
		AgentFingerprintPayload fingerprint,

		@NotBlank
		@Size(min = 12, max = 120)
		String clientSecret) {
}
