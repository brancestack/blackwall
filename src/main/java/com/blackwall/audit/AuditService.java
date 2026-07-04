package com.blackwall.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

	public static final String GENESIS_HASH = "GENESIS";

	private final AuditEventRepository auditEventRepository;

	public AuditService(AuditEventRepository auditEventRepository) {
		this.auditEventRepository = auditEventRepository;
	}

	@Transactional
	public AuditEvent record(AuditEventType type, String actor, String resource, String action, String metadata) {
		String previousHash = auditEventRepository.findTopByOrderByCreatedAtDesc()
				.map(AuditEvent::getEventHash)
				.orElse(GENESIS_HASH);
		String normalizedMetadata = metadata == null || metadata.isBlank() ? "{}" : metadata;
		String eventHash = hash(type, actor, resource, action, normalizedMetadata, previousHash);

		AuditEvent event = new AuditEvent(
				type,
				normalize(actor),
				normalize(resource),
				normalize(action),
				normalizedMetadata,
				previousHash,
				eventHash);

		return auditEventRepository.save(event);
	}

	@Transactional(readOnly = true)
	public List<AuditEvent> findLatest() {
		return auditEventRepository.findAll()
				.stream()
				.sorted((left, right) -> right.getCreatedAt().compareTo(left.getCreatedAt()))
				.limit(50)
				.toList();
	}

	private String hash(
			AuditEventType type,
			String actor,
			String resource,
			String action,
			String metadata,
			String previousHash) {
		String payload = String.join("|",
				type.name(),
				normalize(actor),
				normalize(resource),
				normalize(action),
				metadata,
				previousHash);

		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return HexFormat.of().formatHex(digest.digest(payload.getBytes(StandardCharsets.UTF_8)));
		} catch (NoSuchAlgorithmException exception) {
			throw new IllegalStateException("SHA-256 is not available", exception);
		}
	}

	private String normalize(String value) {
		return value == null || value.isBlank() ? "SYSTEM" : value.trim();
	}
}
