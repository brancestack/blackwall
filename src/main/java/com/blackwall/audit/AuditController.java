package com.blackwall.audit;

import java.util.List;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.blackwall.audit.dto.AuditEventResponse;

@RestController
@RequestMapping("/api/v1/audit-events")
public class AuditController {

	private final AuditService auditService;

	public AuditController(AuditService auditService) {
		this.auditService = auditService;
	}

	@GetMapping
	@PreAuthorize("hasRole('ADMIN')")
	List<AuditEventResponse> latest() {
		return auditService.findLatest()
				.stream()
				.map(AuditEventResponse::from)
				.toList();
	}
}
