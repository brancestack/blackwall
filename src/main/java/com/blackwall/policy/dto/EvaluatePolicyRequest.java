package com.blackwall.policy.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record EvaluatePolicyRequest(
		@NotBlank
		@Size(max = 120)
		String resource,

		@NotBlank
		@Size(max = 80)
		String action) {
}
