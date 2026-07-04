package com.blackwall.policy.dto;

import java.time.Instant;
import java.util.UUID;

import com.blackwall.policy.AgentPolicy;
import com.blackwall.policy.PolicyEffect;

public record AgentPolicyResponse(
		UUID id,
		String name,
		UUID agentId,
		String agentCode,
		String resource,
		String action,
		PolicyEffect effect,
		Instant createdAt) {

	public static AgentPolicyResponse from(AgentPolicy policy) {
		return new AgentPolicyResponse(
				policy.getId(),
				policy.getName(),
				policy.getAgent().getId(),
				policy.getAgent().getCode(),
				policy.getResource(),
				policy.getAction(),
				policy.getEffect(),
				policy.getCreatedAt());
	}
}
