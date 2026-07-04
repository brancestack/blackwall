package com.blackwall.agent;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.blackwall.agent.dto.AgentAuthResponse;
import com.blackwall.agent.dto.AgentChallengeRequest;
import com.blackwall.agent.dto.AgentChallengeResponse;
import com.blackwall.agent.dto.AgentHeartbeatRequest;
import com.blackwall.agent.dto.AgentLoginRequest;
import com.blackwall.agent.dto.AgentResponse;
import com.blackwall.common.exception.UnauthorizedException;
import com.blackwall.policy.PolicyService;
import com.blackwall.policy.dto.EvaluatePolicyRequest;
import com.blackwall.policy.dto.PolicyDecisionResponse;
import com.blackwall.security.JwtService;

@Service
public class AgentAuthService {

	private final AgentRepository agentRepository;
	private final AgentService agentService;
	private final PasswordEncoder passwordEncoder;
	private final JwtService jwtService;
	private final PolicyService policyService;
	private final AgentChallengeService agentChallengeService;

	public AgentAuthService(
			AgentRepository agentRepository,
			AgentService agentService,
			PasswordEncoder passwordEncoder,
			JwtService jwtService,
			PolicyService policyService,
			AgentChallengeService agentChallengeService) {
		this.agentRepository = agentRepository;
		this.agentService = agentService;
		this.passwordEncoder = passwordEncoder;
		this.jwtService = jwtService;
		this.policyService = policyService;
		this.agentChallengeService = agentChallengeService;
	}

	@Transactional(readOnly = true)
	public AgentAuthResponse login(AgentLoginRequest request) {
		Agent agent = agentRepository.findByCode(request.code().trim().toLowerCase())
				.orElseThrow(() -> new UnauthorizedException("Invalid agent credentials"));

		if (agent.getStatus() == AgentStatus.QUARANTINED
				|| agent.getStatus() == AgentStatus.REVOKED
				|| !passwordEncoder.matches(request.clientSecret(), agent.getClientSecretHash())) {
			throw new UnauthorizedException("Invalid agent credentials");
		}

		return new AgentAuthResponse("Bearer", jwtService.generateAgentToken(agent), AgentResponse.from(agent));
	}

	@Transactional
	public AgentChallengeResponse challenge(AgentChallengeRequest request) {
		Agent agent = authenticateAgent(request.code(), request.clientSecret());
		return agentChallengeService.issue(agent);
	}

	@Transactional(noRollbackFor = UnauthorizedException.class)
	public Agent heartbeat(JwtService.JwtAgent principal, AgentHeartbeatRequest request) {
		return agentService.heartbeat(principal.id(), request);
	}

	@Transactional
	public PolicyDecisionResponse evaluatePolicy(JwtService.JwtAgent principal, EvaluatePolicyRequest request) {
		Agent agent = agentRepository.findById(principal.id())
				.orElseThrow(() -> new UnauthorizedException("Invalid agent token"));

		return policyService.evaluateAgent(agent, request);
	}

	private Agent authenticateAgent(String code, String clientSecret) {
		Agent agent = agentRepository.findByCode(code.trim().toLowerCase())
				.orElseThrow(() -> new UnauthorizedException("Invalid agent credentials"));

		if (agent.getStatus() == AgentStatus.QUARANTINED
				|| agent.getStatus() == AgentStatus.REVOKED
				|| !passwordEncoder.matches(clientSecret, agent.getClientSecretHash())) {
			throw new UnauthorizedException("Invalid agent credentials");
		}

		return agent;
	}
}
