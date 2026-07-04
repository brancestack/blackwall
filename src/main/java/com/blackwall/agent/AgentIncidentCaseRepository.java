package com.blackwall.agent;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

public interface AgentIncidentCaseRepository extends JpaRepository<AgentIncidentCase, UUID> {

	List<AgentIncidentCase> findTop20ByOrderByOpenedAtDesc();

	List<AgentIncidentCase> findByAgentIdOrderByOpenedAtDesc(UUID agentId);

	Optional<AgentIncidentCase> findFirstByAgentIdAndStatusOrderByOpenedAtDesc(UUID agentId, AgentIncidentStatus status);

	Optional<AgentIncidentCase> findFirstByAgentIdAndStatusInOrderByOpenedAtDesc(UUID agentId, List<AgentIncidentStatus> statuses);
}
