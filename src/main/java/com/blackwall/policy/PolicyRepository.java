package com.blackwall.policy;

import java.util.List;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

import com.blackwall.user.UserRole;

public interface PolicyRepository extends JpaRepository<Policy, UUID> {

	boolean existsByRoleAndResourceAndAction(UserRole role, String resource, String action);

	List<Policy> findByRoleAndResourceAndAction(UserRole role, String resource, String action);
}
