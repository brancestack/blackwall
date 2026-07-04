package com.blackwall.agent;

import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

public interface AgentChallengeRepository extends JpaRepository<AgentChallenge, UUID> {

	Optional<AgentChallenge> findByIdAndAgentId(UUID id, UUID agentId);
}
