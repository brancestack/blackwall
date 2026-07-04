package com.blackwall.policy;

import java.time.Instant;
import java.util.UUID;

import com.blackwall.user.UserRole;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

@Entity
@Table(
		name = "policies",
		uniqueConstraints = @UniqueConstraint(
				name = "uk_policy_role_resource_action",
				columnNames = {"role", "resource", "action"}))
public class Policy {

	@Id
	@GeneratedValue(strategy = GenerationType.UUID)
	private UUID id;

	@Column(nullable = false, length = 120)
	private String name;

	@Enumerated(EnumType.STRING)
	@Column(nullable = false, length = 40)
	private UserRole role;

	@Column(nullable = false, length = 120)
	private String resource;

	@Column(nullable = false, length = 80)
	private String action;

	@Enumerated(EnumType.STRING)
	@Column(nullable = false, length = 20)
	private PolicyEffect effect;

	@Column(nullable = false, updatable = false)
	private Instant createdAt = Instant.now();

	protected Policy() {
	}

	public Policy(String name, UserRole role, String resource, String action, PolicyEffect effect) {
		this.name = name;
		this.role = role;
		this.resource = resource;
		this.action = action;
		this.effect = effect;
	}

	public UUID getId() {
		return id;
	}

	public String getName() {
		return name;
	}

	public UserRole getRole() {
		return role;
	}

	public String getResource() {
		return resource;
	}

	public String getAction() {
		return action;
	}

	public PolicyEffect getEffect() {
		return effect;
	}

	public Instant getCreatedAt() {
		return createdAt;
	}
}
