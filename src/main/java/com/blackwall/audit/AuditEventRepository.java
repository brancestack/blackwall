package com.blackwall.audit;

import java.util.Optional;
import java.util.List;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditEventRepository extends JpaRepository<AuditEvent, UUID> {

	Optional<AuditEvent> findTopByOrderByCreatedAtDesc();

	List<AuditEvent> findTop10ByActorOrderByCreatedAtDesc(String actor);
}
