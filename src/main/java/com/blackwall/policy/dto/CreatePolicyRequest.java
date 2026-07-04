package com.blackwall.policy.dto;

import com.blackwall.policy.PolicyEffect;
import com.blackwall.user.UserRole;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record CreatePolicyRequest(
		@NotBlank
		@Size(max = 120)
		String name,

		@NotNull
		UserRole role,

		@NotBlank
		@Size(max = 120)
		String resource,

		@NotBlank
		@Size(max = 80)
		String action,

		@NotNull
		PolicyEffect effect) {
}
