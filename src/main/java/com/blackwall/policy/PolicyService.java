package com.blackwall.policy;

import java.util.List;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.blackwall.agent.Agent;
import com.blackwall.agent.AgentRepository;
import com.blackwall.agent.AgentRiskService;
import com.blackwall.agent.AgentStatus;
import com.blackwall.audit.AuditEventType;
import com.blackwall.audit.AuditService;
import com.blackwall.policy.dto.CreateAgentPolicyRequest;
import com.blackwall.policy.dto.CreatePolicyRequest;
import com.blackwall.policy.dto.EvaluatePolicyRequest;
import com.blackwall.policy.dto.PolicyDecisionResponse;
import com.blackwall.user.UserRole;

@Service
public class PolicyService {

	private final PolicyRepository policyRepository;
	private final AgentPolicyRepository agentPolicyRepository;
	private final AgentRepository agentRepository;
	private final AgentRiskService agentRiskService;
	private final AuditService auditService;

	public PolicyService(
			PolicyRepository policyRepository,
			AgentPolicyRepository agentPolicyRepository,
			AgentRepository agentRepository,
			AgentRiskService agentRiskService,
			AuditService auditService) {
		this.policyRepository = policyRepository;
		this.agentPolicyRepository = agentPolicyRepository;
		this.agentRepository = agentRepository;
		this.agentRiskService = agentRiskService;
		this.auditService = auditService;
	}

	@Transactional
	public Policy create(CreatePolicyRequest request) {
		UserRole role = request.role();
		String resource = normalize(request.resource());
		String action = normalize(request.action());

		if (policyRepository.existsByRoleAndResourceAndAction(role, resource, action)) {
			throw new IllegalArgumentException("Policy already exists for role, resource, and action");
		}

		Policy policy = new Policy(
				request.name().trim(),
				role,
				resource,
				action,
				request.effect());

		Policy savedPolicy = policyRepository.save(policy);

		auditService.record(
				AuditEventType.POLICY_CREATED,
				"SYSTEM",
				resource,
				action,
				"{\"policyId\":\"%s\",\"role\":\"%s\",\"effect\":\"%s\"}".formatted(
						savedPolicy.getId(),
						savedPolicy.getRole(),
						savedPolicy.getEffect()));

		return savedPolicy;
	}

	@Transactional
	public AgentPolicy createAgentPolicy(CreateAgentPolicyRequest request) {
		Agent agent = agentRepository.findById(request.agentId())
				.orElseThrow(() -> new IllegalArgumentException("Agent not found"));
		String resource = normalize(request.resource());
		String action = normalize(request.action());

		if (agentPolicyRepository.existsByAgentIdAndResourceAndAction(agent.getId(), resource, action)) {
			throw new IllegalArgumentException("Policy already exists for agent, resource, and action");
		}

		AgentPolicy policy = new AgentPolicy(
				request.name().trim(),
				agent,
				resource,
				action,
				request.effect());
		AgentPolicy savedPolicy = agentPolicyRepository.save(policy);

		auditService.record(
				AuditEventType.POLICY_CREATED,
				"SYSTEM",
				resource,
				action,
				"{\"agentPolicyId\":\"%s\",\"agentId\":\"%s\",\"agentCode\":\"%s\",\"effect\":\"%s\"}".formatted(
						savedPolicy.getId(),
						agent.getId(),
						agent.getCode(),
						savedPolicy.getEffect()));

		return savedPolicy;
	}

	@Transactional
	public PolicyDecisionResponse evaluate(UserRole role, EvaluatePolicyRequest request) {
		String resource = normalize(request.resource());
		String action = normalize(request.action());
		List<Policy> policies = policyRepository.findByRoleAndResourceAndAction(role, resource, action);

		boolean denied = policies.stream().anyMatch(policy -> policy.getEffect() == PolicyEffect.DENY);
		if (denied) {
			PolicyDecisionResponse response = new PolicyDecisionResponse(
					PolicyDecision.DENIED,
					role,
					resource,
					action,
					"Matched DENY policy");
			recordEvaluation(role, response);
			return response;
		}

		boolean allowed = policies.stream().anyMatch(policy -> policy.getEffect() == PolicyEffect.ALLOW);
		if (allowed) {
			PolicyDecisionResponse response = new PolicyDecisionResponse(
					PolicyDecision.ALLOWED,
					role,
					resource,
					action,
					"Matched ALLOW policy");
			recordEvaluation(role, response);
			return response;
		}

		PolicyDecisionResponse response = new PolicyDecisionResponse(
				PolicyDecision.DENIED,
				role,
				resource,
				action,
				"No matching policy");
		recordEvaluation(role, response);
		return response;
	}

	@Transactional
	public PolicyDecisionResponse evaluateAgent(Agent agent, EvaluatePolicyRequest request) {
		String resource = normalize(request.resource());
		String action = normalize(request.action());

		if (agent.getStatus() == AgentStatus.QUARANTINED || agent.getStatus() == AgentStatus.REVOKED) {
			PolicyDecisionResponse response = new PolicyDecisionResponse(
					PolicyDecision.DENIED,
					null,
					resource,
					action,
					"Agent is " + agent.getStatus());
			agentRiskService.increaseRisk(agent, AgentRiskService.POLICY_DENIED_POINTS, response.reason());
			recordAgentEvaluation(agent, response);
			return response;
		}

		List<AgentPolicy> policies = agentPolicyRepository.findByAgentIdAndResourceAndAction(agent.getId(), resource, action);

		boolean denied = policies.stream().anyMatch(policy -> policy.getEffect() == PolicyEffect.DENY);
		if (denied) {
			PolicyDecisionResponse response = new PolicyDecisionResponse(
					PolicyDecision.DENIED,
					null,
					resource,
					action,
					"Matched agent DENY policy");
			agentRiskService.increaseRisk(agent, AgentRiskService.POLICY_DENIED_POINTS, response.reason());
			recordAgentEvaluation(agent, response);
			return response;
		}

		boolean allowed = policies.stream().anyMatch(policy -> policy.getEffect() == PolicyEffect.ALLOW);
		if (allowed) {
			PolicyDecisionResponse response = new PolicyDecisionResponse(
					PolicyDecision.ALLOWED,
					null,
					resource,
					action,
					"Matched agent ALLOW policy");
			recordAgentEvaluation(agent, response);
			return response;
		}

		PolicyDecisionResponse response = new PolicyDecisionResponse(
				PolicyDecision.DENIED,
				null,
				resource,
				action,
				"No matching agent policy");
		agentRiskService.increaseRisk(agent, AgentRiskService.POLICY_DENIED_POINTS, response.reason());
		recordAgentEvaluation(agent, response);
		return response;
	}

	private void recordEvaluation(UserRole role, PolicyDecisionResponse response) {
		auditService.record(
				AuditEventType.POLICY_EVALUATED,
				role.name(),
				response.resource(),
				response.action(),
				"{\"decision\":\"%s\",\"reason\":\"%s\"}".formatted(response.decision(), response.reason()));
	}

	private void recordAgentEvaluation(Agent agent, PolicyDecisionResponse response) {
		auditService.record(
				AuditEventType.POLICY_EVALUATED,
				agent.getCode(),
				response.resource(),
				response.action(),
				"{\"agentId\":\"%s\",\"decision\":\"%s\",\"reason\":\"%s\"}".formatted(
						agent.getId(),
						response.decision(),
						response.reason()));
	}

	private String normalize(String value) {
		return value.trim().toUpperCase();
	}
}
