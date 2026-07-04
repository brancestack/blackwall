package com.blackwall.policy;

import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.blackwall.policy.dto.CreatePolicyRequest;
import com.blackwall.policy.dto.AgentPolicyResponse;
import com.blackwall.policy.dto.CreateAgentPolicyRequest;
import com.blackwall.policy.dto.EvaluatePolicyRequest;
import com.blackwall.policy.dto.PolicyDecisionResponse;
import com.blackwall.policy.dto.PolicyResponse;
import com.blackwall.security.JwtService;
import com.blackwall.user.UserRole;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/v1/policies")
public class PolicyController {

	private final PolicyService policyService;

	public PolicyController(PolicyService policyService) {
		this.policyService = policyService;
	}

	@PostMapping
	@ResponseStatus(HttpStatus.CREATED)
	@PreAuthorize("hasRole('ADMIN')")
	PolicyResponse create(@Valid @RequestBody CreatePolicyRequest request) {
		return PolicyResponse.from(policyService.create(request));
	}

	@PostMapping("/agents")
	@ResponseStatus(HttpStatus.CREATED)
	@PreAuthorize("hasRole('ADMIN')")
	AgentPolicyResponse createAgentPolicy(@Valid @RequestBody CreateAgentPolicyRequest request) {
		return AgentPolicyResponse.from(policyService.createAgentPolicy(request));
	}

	@PostMapping("/evaluate")
	PolicyDecisionResponse evaluate(
			@AuthenticationPrincipal JwtService.JwtUser user,
			@Valid @RequestBody EvaluatePolicyRequest request) {
		return policyService.evaluate(UserRole.valueOf(user.role()), request);
	}
}
