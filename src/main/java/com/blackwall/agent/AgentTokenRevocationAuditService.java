package com.blackwall.agent;

import org.springframework.stereotype.Service;

import com.blackwall.audit.AuditEventType;
import com.blackwall.audit.AuditService;

@Service
public class AgentTokenRevocationAuditService {

	private final AuditService auditService;

	public AgentTokenRevocationAuditService(AuditService auditService) {
		this.auditService = auditService;
	}

	public void record(Agent agent, String trigger, String reason) {
		auditService.record(
				AuditEventType.AGENT_TOKENS_REVOKED,
				agent.getCode(),
				"AGENT",
				"REVOKE_TOKENS",
				"{\"agentId\":\"%s\",\"securityVersion\":%d,\"status\":\"%s\",\"trigger\":\"%s\",\"reason\":\"%s\"}".formatted(
						agent.getId(),
						agent.getSecurityVersion(),
						agent.getStatus(),
						trigger,
						reason));
	}
}
