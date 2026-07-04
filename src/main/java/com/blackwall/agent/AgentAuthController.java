package com.blackwall.agent;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.blackwall.agent.dto.AgentAuthResponse;
import com.blackwall.agent.dto.AgentChallengeRequest;
import com.blackwall.agent.dto.AgentChallengeResponse;
import com.blackwall.agent.dto.AgentHeartbeatRequest;
import com.blackwall.agent.dto.AgentLoginRequest;
import com.blackwall.agent.dto.AgentResponse;
import com.blackwall.policy.dto.EvaluatePolicyRequest;
import com.blackwall.policy.dto.PolicyDecisionResponse;
import com.blackwall.security.JwtService;

import jakarta.validation.Valid;

@RestController
@RequestMapping("/api/v1/agent-auth")
public class AgentAuthController {

	private final AgentAuthService agentAuthService;

	public AgentAuthController(AgentAuthService agentAuthService) {
		this.agentAuthService = agentAuthService;
	}

	@PostMapping("/login")
	AgentAuthResponse login(@Valid @RequestBody AgentLoginRequest request) {
		return agentAuthService.login(request);
	}

	@PostMapping("/challenge")
	AgentChallengeResponse challenge(@Valid @RequestBody AgentChallengeRequest request) {
		return agentAuthService.challenge(request);
	}

	@PostMapping("/heartbeat")
	@PreAuthorize("hasRole('AGENT')")
	AgentResponse heartbeat(
			@AuthenticationPrincipal JwtService.JwtAgent principal,
			@Valid @RequestBody AgentHeartbeatRequest request) {
		return AgentResponse.from(agentAuthService.heartbeat(principal, request));
	}

	@PostMapping("/policies/evaluate")
	@PreAuthorize("hasRole('AGENT')")
	PolicyDecisionResponse evaluatePolicy(
			@AuthenticationPrincipal JwtService.JwtAgent principal,
			@Valid @RequestBody EvaluatePolicyRequest request) {
		return agentAuthService.evaluatePolicy(principal, request);
	}
}
