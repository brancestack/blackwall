package com.blackwall.agent;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import com.blackwall.audit.AuditEventRepository;
import com.blackwall.agent.dto.AgentFingerprintPayload;
import com.blackwall.policy.AgentPolicyRepository;
import com.blackwall.policy.PolicyRepository;
import com.blackwall.user.User;
import com.blackwall.user.UserRepository;
import com.blackwall.user.UserRole;
import com.jayway.jsonpath.JsonPath;

@SpringBootTest
@AutoConfigureMockMvc
class AgentControllerIntegrationTest {

	private static final AgentFingerprintPayload FINGERPRINT = new AgentFingerprintPayload(
			"1.0.0",
			"dev",
			"runtime-research-01",
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
	private static final AgentFingerprintPayload DIFFERENT_FINGERPRINT = new AgentFingerprintPayload(
			"1.0.0",
			"dev",
			"runtime-research-01",
			"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
	private static final String CLIENT_SECRET = "agent-secret-123";

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private PolicyRepository policyRepository;

	@Autowired
	private AgentPolicyRepository agentPolicyRepository;

	@Autowired
	private AgentChallengeRepository agentChallengeRepository;

	@Autowired
	private AgentIncidentCaseRepository agentIncidentCaseRepository;

	@Autowired
	private AgentRepository agentRepository;

	@Autowired
	private AuditEventRepository auditEventRepository;

	@Autowired
	private PasswordEncoder passwordEncoder;

	@Autowired
	private AgentFingerprintService agentFingerprintService;

	@BeforeEach
	void cleanDatabase() {
		auditEventRepository.deleteAll();
		agentPolicyRepository.deleteAll();
		policyRepository.deleteAll();
		agentChallengeRepository.deleteAll();
		agentIncidentCaseRepository.deleteAll();
		agentRepository.deleteAll();
		userRepository.deleteAll();
	}

	@Test
	void adminCreatesAndListsAgent() throws Exception {
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);

		mockMvc.perform(post("/api/v1/agents")
				.header("Authorization", "Bearer " + adminToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "code": "Research-Agent-01",
						  "name": "Research Agent",
						  "ownerEmail": "owner@blackwall.local",
						  "fingerprint": %s,
						  "clientSecret": "%s"
						}
						""".formatted(fingerprintJson(FINGERPRINT), CLIENT_SECRET)))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.code").value("research-agent-01"))
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.trustScore").value(100))
				.andExpect(jsonPath("$.riskScore").value(0));

		mockMvc.perform(get("/api/v1/agents")
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(1)))
				.andExpect(jsonPath("$[0].code").value("research-agent-01"));
	}

	@Test
	void acceptsHeartbeatWhenFingerprintMatches() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));
		String agentToken = loginAgent("research-agent-01", CLIENT_SECRET);
		Challenge challenge = requestChallenge("research-agent-01", CLIENT_SECRET);

		mockMvc.perform(post("/api/v1/agent-auth/heartbeat")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "challengeId": "%s",
						  "challengeResponse": "%s",
						  "fingerprint": %s
						}
						""".formatted(challenge.id(), challenge.response(), fingerprintJson(FINGERPRINT))))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.agentVersion").value("1.0.0"))
				.andExpect(jsonPath("$.environment").value("dev"))
				.andExpect(jsonPath("$.lastHeartbeatAt").exists());
	}

	@Test
	void marksAgentSuspiciousWhenFingerprintDoesNotMatch() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));
		String agentToken = loginAgent("research-agent-01", CLIENT_SECRET);
		Challenge challenge = requestChallenge("research-agent-01", CLIENT_SECRET);

		mockMvc.perform(post("/api/v1/agent-auth/heartbeat")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "challengeId": "%s",
						  "challengeResponse": "%s",
						  "fingerprint": %s
						}
						""".formatted(challenge.id(), challenge.response(), fingerprintJson(DIFFERENT_FINGERPRINT))))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("SUSPICIOUS"))
				.andExpect(jsonPath("$.trustScore").value(30))
				.andExpect(jsonPath("$.riskScore").value(70));
	}

	@Test
	void marksAgentSuspiciousWhenChallengeIsUnknownEvenWithValidToken() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));
		String agentToken = loginAgent("research-agent-01", CLIENT_SECRET);
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);

		mockMvc.perform(post("/api/v1/agent-auth/heartbeat")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "challengeId": "00000000-0000-0000-0000-000000000000",
						  "challengeResponse": "invalid",
						  "fingerprint": %s
						}
						""".formatted(fingerprintJson(FINGERPRINT))))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.message").value("Invalid agent challenge"));

		mockMvc.perform(get("/api/v1/agents/%s/risk".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("SUSPICIOUS"))
				.andExpect(jsonPath("$.riskScore").value(60))
				.andExpect(jsonPath("$.trustScore").value(40))
				.andExpect(jsonPath("$.recentEvents", hasSize(4)))
				.andExpect(jsonPath("$.recentEvents[0].type").value("AGENT_CHALLENGE_REJECTED"))
				.andExpect(jsonPath("$.recentEvents[1].type").value("AGENT_COMPROMISE_SUSPECTED"))
				.andExpect(jsonPath("$.recentEvents[1].metadata").value(org.hamcrest.Matchers.containsString("RETRY_CHALLENGE")))
				.andExpect(jsonPath("$.recentEvents[2].type").value("AGENT_INCIDENT_OPENED"))
				.andExpect(jsonPath("$.recentEvents[3].type").value("AGENT_RISK_INCREASED"));

		mockMvc.perform(get("/api/v1/agents/%s/incidents".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(1)))
				.andExpect(jsonPath("$[0].status").value("OPEN"))
				.andExpect(jsonPath("$[0].reason").value("Challenge not found"));
	}

	@Test
	void containsAgentAfterConfirmedCompromiseSignals() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));
		String agentToken = loginAgent("research-agent-01", CLIENT_SECRET);
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);
		Challenge challenge = requestChallenge("research-agent-01", CLIENT_SECRET);

		mockMvc.perform(post("/api/v1/agent-auth/heartbeat")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "challengeId": "%s",
						  "challengeResponse": "%s",
						  "fingerprint": %s
						}
						""".formatted(challenge.id(), challenge.response(), fingerprintJson(DIFFERENT_FINGERPRINT))))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("SUSPICIOUS"))
				.andExpect(jsonPath("$.riskScore").value(70));

		mockMvc.perform(post("/api/v1/agent-auth/heartbeat")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "challengeId": "00000000-0000-0000-0000-000000000000",
						  "challengeResponse": "invalid",
						  "fingerprint": %s
						}
						""".formatted(fingerprintJson(FINGERPRINT))))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.message").value("Invalid agent challenge"));

		mockMvc.perform(get("/api/v1/agents/%s/risk".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("QUARANTINED"))
				.andExpect(jsonPath("$.riskScore").value(100))
				.andExpect(jsonPath("$.trustScore").value(0))
				.andExpect(jsonPath("$.recentEvents[0].type").value("AGENT_CHALLENGE_REJECTED"))
				.andExpect(jsonPath("$.recentEvents[1].type").value("AGENT_AUTO_QUARANTINED"))
				.andExpect(jsonPath("$.recentEvents[2].type").value("AGENT_CONTAINMENT_ENFORCED"))
				.andExpect(jsonPath("$.recentEvents[3].type").value("AGENT_TOKENS_REVOKED"))
				.andExpect(jsonPath("$.recentEvents[4].type").value("AGENT_INCIDENT_CONFIRMED"));
	}

	@Test
	void adminCanConfirmCompromiseAndContainSuspiciousAgent() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));
		String agentToken = loginAgent("research-agent-01", CLIENT_SECRET);
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);
		Challenge challenge = requestChallenge("research-agent-01", CLIENT_SECRET);

		mockMvc.perform(post("/api/v1/agent-auth/heartbeat")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "challengeId": "%s",
						  "challengeResponse": "%s",
						  "fingerprint": %s
						}
						""".formatted(challenge.id(), challenge.response(), fingerprintJson(DIFFERENT_FINGERPRINT))))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("SUSPICIOUS"));

		mockMvc.perform(post("/api/v1/agents/%s/confirm-compromise".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "notes": "Operator confirmed hostile runtime behavior"
						}
						"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("QUARANTINED"))
				.andExpect(jsonPath("$.riskScore").value(100))
				.andExpect(jsonPath("$.trustScore").value(0));

		mockMvc.perform(get("/api/v1/agents/%s/incidents".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[0].status").value("CONFIRMED"))
				.andExpect(jsonPath("$[0].reviewer").value("admin@blackwall.local"))
				.andExpect(jsonPath("$[0].notes").value("Operator confirmed hostile runtime behavior"));

		mockMvc.perform(post("/api/v1/agents/%s/resolve-incident".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "notes": "Containment completed and evidence exported"
						}
						"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("RESOLVED"))
				.andExpect(jsonPath("$.reviewer").value("admin@blackwall.local"))
				.andExpect(jsonPath("$.resolvedAt").exists());
	}

	@Test
	void adminCanClearFalsePositiveSuspicion() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));
		String agentToken = loginAgent("research-agent-01", CLIENT_SECRET);
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);
		Challenge challenge = requestChallenge("research-agent-01", CLIENT_SECRET);

		mockMvc.perform(post("/api/v1/agent-auth/heartbeat")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "challengeId": "%s",
						  "challengeResponse": "%s",
						  "fingerprint": %s
						}
						""".formatted(challenge.id(), challenge.response(), fingerprintJson(DIFFERENT_FINGERPRINT))))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("SUSPICIOUS"));

		mockMvc.perform(post("/api/v1/agents/%s/clear-suspicion".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "notes": "Approved config rollout caused fingerprint drift"
						}
						"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.riskScore").value(0))
				.andExpect(jsonPath("$.trustScore").value(100));

		mockMvc.perform(get("/api/v1/agents/%s/incidents".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[0].status").value("FALSE_POSITIVE"))
				.andExpect(jsonPath("$[0].reviewer").value("admin@blackwall.local"));
	}

	@Test
	void adminCanManuallyQuarantineAndRevokeAgent() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"executor-agent-01",
				"Executor Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);

		mockMvc.perform(post("/api/v1/agents/%s/quarantine".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("QUARANTINED"));

		mockMvc.perform(post("/api/v1/agents/%s/revoke".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("REVOKED"))
				.andExpect(jsonPath("$.securityVersion").value(2));
	}

	@Test
	void adminCanRevokeExistingAgentTokens() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));
		String agentToken = loginAgent("research-agent-01", CLIENT_SECRET);
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);

		mockMvc.perform(post("/api/v1/agents/%s/revoke-tokens".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.securityVersion").value(1));

		mockMvc.perform(get("/api/v1/agents/%s/risk".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.recentEvents", hasSize(1)))
				.andExpect(jsonPath("$.recentEvents[0].type").value("AGENT_TOKENS_REVOKED"))
				.andExpect(jsonPath("$.recentEvents[0].metadata").value(org.hamcrest.Matchers.containsString("\"trigger\":\"MANUAL_TOKEN_REVOCATION\"")))
				.andExpect(jsonPath("$.recentEvents[0].metadata").value(org.hamcrest.Matchers.containsString("\"securityVersion\":1")));

		mockMvc.perform(post("/api/v1/agent-auth/heartbeat")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "challengeId": "00000000-0000-0000-0000-000000000000",
						  "challengeResponse": "invalid",
						  "fingerprint": %s
						}
						""".formatted(fingerprintJson(FINGERPRINT))))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.message").value("Invalid token"));
	}

	@Test
	void nonAdminCannotCreateAgent() throws Exception {
		String viewerToken = createUserAndLogin("viewer@blackwall.local", UserRole.VIEWER);

		mockMvc.perform(post("/api/v1/agents")
				.header("Authorization", "Bearer " + viewerToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "code": "research-agent-01",
						  "name": "Research Agent",
						  "ownerEmail": "owner@blackwall.local",
						  "fingerprint": %s,
						  "clientSecret": "%s"
						}
						""".formatted(fingerprintJson(FINGERPRINT), CLIENT_SECRET)))
				.andExpect(status().isForbidden());
	}

	@Test
	void rejectsAgentLoginWithInvalidSecret() throws Exception {
		agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));

		mockMvc.perform(post("/api/v1/agent-auth/login")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "code": "research-agent-01",
						  "clientSecret": "wrong-secret"
						}
						"""))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.message").value("Invalid agent credentials"));
	}

	@Test
	void rejectsAgentLoginAfterQuarantine() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));
		agent.quarantine();
		agentRepository.save(agent);

		mockMvc.perform(post("/api/v1/agent-auth/login")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "code": "research-agent-01",
						  "clientSecret": "%s"
						}
						""".formatted(CLIENT_SECRET)))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.message").value("Invalid agent credentials"));
	}

	@Test
	void adminViewsAgentRiskStateWithRecentEvents() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				agentFingerprintService.calculate(FINGERPRINT),
				passwordEncoder.encode(CLIENT_SECRET)));
		String agentToken = loginAgent("research-agent-01", CLIENT_SECRET);
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);
		Challenge challenge = requestChallenge("research-agent-01", CLIENT_SECRET);

		mockMvc.perform(post("/api/v1/agent-auth/heartbeat")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "challengeId": "%s",
						  "challengeResponse": "%s",
						  "fingerprint": %s
						}
						""".formatted(challenge.id(), challenge.response(), fingerprintJson(DIFFERENT_FINGERPRINT))))
				.andExpect(status().isOk());

		mockMvc.perform(get("/api/v1/agents/%s/risk".formatted(agent.getId()))
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.code").value("research-agent-01"))
				.andExpect(jsonPath("$.status").value("SUSPICIOUS"))
				.andExpect(jsonPath("$.riskScore").value(70))
				.andExpect(jsonPath("$.trustScore").value(30))
				.andExpect(jsonPath("$.recentEvents", hasSize(6)))
				.andExpect(jsonPath("$.recentEvents[0].type").value("AGENT_FINGERPRINT_MISMATCH"))
				.andExpect(jsonPath("$.recentEvents[1].type").value("AGENT_COMPROMISE_SUSPECTED"))
				.andExpect(jsonPath("$.recentEvents[2].type").value("AGENT_INCIDENT_OPENED"))
				.andExpect(jsonPath("$.recentEvents[3].type").value("AGENT_RISK_INCREASED"))
				.andExpect(jsonPath("$.recentEvents[4].type").value("AGENT_CHALLENGE_ACCEPTED"))
				.andExpect(jsonPath("$.recentEvents[5].type").value("AGENT_CHALLENGE_ISSUED"));
	}

	private String createUserAndLogin(String email, UserRole role) throws Exception {
		userRepository.save(new User(
				email.substring(0, email.indexOf('@')),
				email,
				passwordEncoder.encode("blackwall123"),
				role));

		String response = mockMvc.perform(post("/api/v1/auth/login")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "email": "%s",
						  "password": "blackwall123"
						}
						""".formatted(email)))
				.andExpect(status().isOk())
				.andReturn()
				.getResponse()
				.getContentAsString();

		return JsonPath.read(response, "$.accessToken");
	}

	private String loginAgent(String code, String clientSecret) throws Exception {
		String response = mockMvc.perform(post("/api/v1/agent-auth/login")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "code": "%s",
						  "clientSecret": "%s"
						}
						""".formatted(code, clientSecret)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.tokenType").value("Bearer"))
				.andReturn()
				.getResponse()
				.getContentAsString();

		return JsonPath.read(response, "$.accessToken");
	}

	private Challenge requestChallenge(String code, String clientSecret) throws Exception {
		String response = mockMvc.perform(post("/api/v1/agent-auth/challenge")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "code": "%s",
						  "clientSecret": "%s"
						}
						""".formatted(code, clientSecret)))
				.andExpect(status().isOk())
				.andReturn()
				.getResponse()
				.getContentAsString();

		return new Challenge(
				JsonPath.read(response, "$.challengeId"),
				JsonPath.read(response, "$.challenge"));
	}

	private String fingerprintJson(AgentFingerprintPayload fingerprint) {
		return """
				{
				  "agentVersion": "%s",
				  "environment": "%s",
				  "runtimeId": "%s",
				  "configHash": "%s"
				}
				""".formatted(
				fingerprint.agentVersion(),
				fingerprint.environment(),
				fingerprint.runtimeId(),
				fingerprint.configHash());
	}

	private record Challenge(String id, String response) {
	}
}
