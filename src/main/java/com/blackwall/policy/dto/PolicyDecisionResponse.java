package com.blackwall.policy.dto;

import com.blackwall.policy.PolicyDecision;
import com.blackwall.user.UserRole;

public record PolicyDecisionResponse(
		PolicyDecision decision,
		UserRole role,
		String resource,
		String action,
		String reason) {
}
