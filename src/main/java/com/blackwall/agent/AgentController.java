package com.blackwall.agent;

import java.util.List;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.blackwall.agent.dto.AgentHeartbeatRequest;
import com.blackwall.agent.dto.AgentIncidentResponse;
import com.blackwall.agent.dto.AgentRiskResponse;
import com.blackwall.agent.dto.AgentResponse;
import com.blackwall.agent.dto.CreateAgentRequest;
import com.blackwall.agent.dto.ReviewAgentIncidentRequest;
import com.blackwall.security.JwtService;

import jakarta.validation.Valid;
import org.springframework.security.core.annotation.AuthenticationPrincipal;

@RestController
@RequestMapping("/api/v1/agents")
public class AgentController {

	private final AgentService agentService;

	public AgentController(AgentService agentService) {
		this.agentService = agentService;
	}

	@PostMapping
	@ResponseStatus(HttpStatus.CREATED)
	@PreAuthorize("hasRole('ADMIN')")
	AgentResponse create(@Valid @RequestBody CreateAgentRequest request) {
		return AgentResponse.from(agentService.create(request));
	}

	@GetMapping
	@PreAuthorize("hasRole('ADMIN')")
	List<AgentResponse> findAll() {
		return agentService.findAll()
				.stream()
				.map(AgentResponse::from)
				.toList();
	}

	@GetMapping("/{id}/risk")
	@PreAuthorize("hasRole('ADMIN')")
	AgentRiskResponse risk(@PathVariable UUID id) {
		return agentService.risk(id);
	}

	@GetMapping("/incidents")
	@PreAuthorize("hasRole('ADMIN')")
	List<AgentIncidentResponse> incidents() {
		return agentService.incidents();
	}

	@GetMapping("/{id}/incidents")
	@PreAuthorize("hasRole('ADMIN')")
	List<AgentIncidentResponse> incidents(@PathVariable UUID id) {
		return agentService.incidents(id);
	}

	@PostMapping("/{id}/heartbeat")
	@PreAuthorize("hasRole('ADMIN')")
	AgentResponse heartbeat(@PathVariable UUID id, @Valid @RequestBody AgentHeartbeatRequest request) {
		return AgentResponse.from(agentService.heartbeat(id, request));
	}

	@PostMapping("/{id}/quarantine")
	@PreAuthorize("hasRole('ADMIN')")
	AgentResponse quarantine(@PathVariable UUID id) {
		return AgentResponse.from(agentService.quarantine(id));
	}

	@PostMapping("/{id}/revoke")
	@PreAuthorize("hasRole('ADMIN')")
	AgentResponse revoke(@PathVariable UUID id) {
		return AgentResponse.from(agentService.revoke(id));
	}

	@PostMapping("/{id}/revoke-tokens")
	@PreAuthorize("hasRole('ADMIN')")
	AgentResponse revokeTokens(@PathVariable UUID id) {
		return AgentResponse.from(agentService.revokeTokens(id));
	}

	@PostMapping("/{id}/confirm-compromise")
	@PreAuthorize("hasRole('ADMIN')")
	AgentResponse confirmCompromise(
			@PathVariable UUID id,
			@AuthenticationPrincipal JwtService.JwtUser principal,
			@Valid @RequestBody ReviewAgentIncidentRequest request) {
		return AgentResponse.from(agentService.confirmCompromise(id, principal.email(), request));
	}

	@PostMapping("/{id}/clear-suspicion")
	@PreAuthorize("hasRole('ADMIN')")
	AgentResponse clearSuspicion(
			@PathVariable UUID id,
			@AuthenticationPrincipal JwtService.JwtUser principal,
			@Valid @RequestBody ReviewAgentIncidentRequest request) {
		return AgentResponse.from(agentService.clearSuspicion(id, principal.email(), request));
	}

	@PostMapping("/{id}/resolve-incident")
	@PreAuthorize("hasRole('ADMIN')")
	AgentIncidentResponse resolveIncident(
			@PathVariable UUID id,
			@AuthenticationPrincipal JwtService.JwtUser principal,
			@Valid @RequestBody ReviewAgentIncidentRequest request) {
		return agentService.resolveIncident(id, principal.email(), request);
	}
}
