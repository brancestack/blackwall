package com.blackwall.policy.dto;

import java.util.UUID;

import com.blackwall.policy.PolicyEffect;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record CreateAgentPolicyRequest(
		@NotBlank
		@Size(max = 120)
		String name,

		@NotNull
		UUID agentId,

		@NotBlank
		@Size(max = 120)
		String resource,

		@NotBlank
		@Size(max = 80)
		String action,

		@NotNull
		PolicyEffect effect) {
}
