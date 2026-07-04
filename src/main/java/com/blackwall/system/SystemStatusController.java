package com.blackwall.system;

import java.time.Instant;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/system")
public class SystemStatusController {

	@GetMapping("/status")
	SystemStatusResponse status() {
		return new SystemStatusResponse("blackwall", "UP", Instant.now());
	}

	record SystemStatusResponse(String service, String status, Instant timestamp) {
	}
}
