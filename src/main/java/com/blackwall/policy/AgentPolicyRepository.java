package com.blackwall.policy;

import java.util.List;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

public interface AgentPolicyRepository extends JpaRepository<AgentPolicy, UUID> {

	boolean existsByAgentIdAndResourceAndAction(UUID agentId, String resource, String action);

	List<AgentPolicy> findByAgentIdAndResourceAndAction(UUID agentId, String resource, String action);
}
