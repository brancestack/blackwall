package com.blackwall.agent;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;

import org.springframework.stereotype.Service;

import com.blackwall.agent.dto.AgentFingerprintPayload;

@Service
public class AgentFingerprintService {

	public String calculate(AgentFingerprintPayload fingerprint) {
		String canonical = String.join("|",
				normalize(fingerprint.agentVersion()),
				normalize(fingerprint.environment()),
				normalize(fingerprint.runtimeId()),
				normalize(fingerprint.configHash()));

		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return HexFormat.of().formatHex(digest.digest(canonical.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException exception) {
			throw new IllegalStateException("SHA-256 is not available", exception);
		}
	}

	private String normalize(String value) {
		return value.trim().toLowerCase(Locale.ROOT);
	}
}
