package com.blackwall.policy;

import java.time.Instant;
import java.util.UUID;

import com.blackwall.agent.Agent;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

@Entity
@Table(
		name = "agent_policies",
		uniqueConstraints = @UniqueConstraint(
				name = "uk_agent_policy_agent_resource_action",
				columnNames = {"agent_id", "resource", "action"}))
public class AgentPolicy {

	@Id
	@GeneratedValue(strategy = GenerationType.UUID)
	private UUID id;

	@Column(nullable = false, length = 120)
	private String name;

	@ManyToOne(fetch = FetchType.LAZY, optional = false)
	@JoinColumn(name = "agent_id", nullable = false)
	private Agent agent;

	@Column(nullable = false, length = 120)
	private String resource;

	@Column(nullable = false, length = 80)
	private String action;

	@Enumerated(EnumType.STRING)
	@Column(nullable = false, length = 20)
	private PolicyEffect effect;

	@Column(nullable = false, updatable = false)
	private Instant createdAt = Instant.now();

	protected AgentPolicy() {
	}

	public AgentPolicy(String name, Agent agent, String resource, String action, PolicyEffect effect) {
		this.name = name;
		this.agent = agent;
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

	public Agent getAgent() {
		return agent;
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
