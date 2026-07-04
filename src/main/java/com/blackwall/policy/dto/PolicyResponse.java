package com.blackwall.policy.dto;

import java.time.Instant;
import java.util.UUID;

import com.blackwall.policy.Policy;
import com.blackwall.policy.PolicyEffect;
import com.blackwall.user.UserRole;

public record PolicyResponse(
		UUID id,
		String name,
		UserRole role,
		String resource,
		String action,
		PolicyEffect effect,
		Instant createdAt) {

	public static PolicyResponse from(Policy policy) {
		return new PolicyResponse(
				policy.getId(),
				policy.getName(),
				policy.getRole(),
				policy.getResource(),
				policy.getAction(),
				policy.getEffect(),
				policy.getCreatedAt());
	}
}
