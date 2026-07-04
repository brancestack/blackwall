package com.blackwall.agent;

import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

public interface AgentRepository extends JpaRepository<Agent, UUID> {

	boolean existsByCode(String code);

	Optional<Agent> findByCode(String code);
}
