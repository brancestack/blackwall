package com.blackwall.agent.dto;

import jakarta.validation.constraints.Size;

public record ReviewAgentIncidentRequest(
		@Size(max = 2000)
		String notes) {
}
