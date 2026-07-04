package com.blackwall.agent;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

import org.springframework.stereotype.Service;

import com.blackwall.agent.dto.AgentChallengeResponse;
import com.blackwall.audit.AuditEventType;
import com.blackwall.audit.AuditService;
import com.blackwall.common.exception.UnauthorizedException;

@Service
public class AgentChallengeService {

	private static final int CHALLENGE_BYTES = 32;
	private static final long CHALLENGE_TTL_SECONDS = 60;

	private final AgentChallengeRepository agentChallengeRepository;
	private final AuditService auditService;
	private final AgentRiskService agentRiskService;
	private final SecureRandom secureRandom = new SecureRandom();

	public AgentChallengeService(
			AgentChallengeRepository agentChallengeRepository,
			AuditService auditService,
			AgentRiskService agentRiskService) {
		this.agentChallengeRepository = agentChallengeRepository;
		this.auditService = auditService;
		this.agentRiskService = agentRiskService;
	}

	public AgentChallengeResponse issue(Agent agent) {
		String challenge = randomChallenge();
		Instant expiresAt = Instant.now().plusSeconds(CHALLENGE_TTL_SECONDS);
		AgentChallenge savedChallenge = agentChallengeRepository.save(new AgentChallenge(agent, hash(challenge), expiresAt));

		auditService.record(
				AuditEventType.AGENT_CHALLENGE_ISSUED,
				agent.getCode(),
				"AGENT",
				"CHALLENGE",
				"{\"agentId\":\"%s\",\"challengeId\":\"%s\",\"expiresAt\":\"%s\"}".formatted(
						agent.getId(),
						savedChallenge.getId(),
						expiresAt));

		return new AgentChallengeResponse(savedChallenge.getId(), challenge, expiresAt);
	}

	public void validateAndConsume(Agent agent, UUID challengeId, String challengeResponse) {
		AgentChallenge challenge = agentChallengeRepository.findByIdAndAgentId(challengeId, agent.getId())
				.orElseThrow(() -> rejected(agent, challengeId, "Challenge not found", AgentRiskService.CRITICAL_CHALLENGE_REJECTED_POINTS));

		Instant now = Instant.now();
		if (!challenge.isUsable(now)) {
			throw rejected(agent, challengeId, "Challenge expired or already used", AgentRiskService.CHALLENGE_REJECTED_POINTS);
		}

		if (!challenge.getChallengeHash().equals(hash(challengeResponse.trim()))) {
			throw rejected(agent, challengeId, "Challenge response mismatch", AgentRiskService.CRITICAL_CHALLENGE_REJECTED_POINTS);
		}

		challenge.use();
		auditService.record(
				AuditEventType.AGENT_CHALLENGE_ACCEPTED,
				agent.getCode(),
				"AGENT",
				"CHALLENGE",
				"{\"agentId\":\"%s\",\"challengeId\":\"%s\"}".formatted(agent.getId(), challenge.getId()));
	}

	private UnauthorizedException rejected(Agent agent, UUID challengeId, String reason, int riskPoints) {
		agentRiskService.increaseRisk(agent, riskPoints, reason);
		auditService.record(
				AuditEventType.AGENT_CHALLENGE_REJECTED,
				agent.getCode(),
				"AGENT",
				"CHALLENGE",
				"{\"agentId\":\"%s\",\"challengeId\":\"%s\",\"reason\":\"%s\"}".formatted(
						agent.getId(),
						challengeId,
						reason));
		return new UnauthorizedException("Invalid agent challenge");
	}

	private String randomChallenge() {
		byte[] bytes = new byte[CHALLENGE_BYTES];
		secureRandom.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private String hash(String value) {
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
		}
		catch (NoSuchAlgorithmException exception) {
			throw new IllegalStateException("SHA-256 is not available", exception);
		}
	}
}
