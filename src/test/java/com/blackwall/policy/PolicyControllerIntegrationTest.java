package com.blackwall.policy;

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

import com.blackwall.agent.Agent;
import com.blackwall.agent.AgentChallengeRepository;
import com.blackwall.agent.AgentIncidentCaseRepository;
import com.blackwall.agent.AgentRepository;
import com.blackwall.user.User;
import com.blackwall.user.UserRepository;
import com.blackwall.user.UserRole;
import com.jayway.jsonpath.JsonPath;

@SpringBootTest
@AutoConfigureMockMvc
class PolicyControllerIntegrationTest {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private PolicyRepository policyRepository;

	@Autowired
	private AgentPolicyRepository agentPolicyRepository;

	@Autowired
	private AgentRepository agentRepository;

	@Autowired
	private AgentChallengeRepository agentChallengeRepository;

	@Autowired
	private AgentIncidentCaseRepository agentIncidentCaseRepository;

	@Autowired
	private PasswordEncoder passwordEncoder;

	@BeforeEach
	void cleanDatabase() {
		agentPolicyRepository.deleteAll();
		policyRepository.deleteAll();
		agentChallengeRepository.deleteAll();
		agentIncidentCaseRepository.deleteAll();
		agentRepository.deleteAll();
		userRepository.deleteAll();
	}

	@Test
	void adminCreatesPolicy() throws Exception {
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);

		mockMvc.perform(post("/api/v1/policies")
				.header("Authorization", "Bearer " + adminToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "name": "Admins can read agents",
						  "role": "ADMIN",
						  "resource": "agents",
						  "action": "read",
						  "effect": "ALLOW"
						}
						"""))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.name").value("Admins can read agents"))
				.andExpect(jsonPath("$.role").value("ADMIN"))
				.andExpect(jsonPath("$.resource").value("AGENTS"))
				.andExpect(jsonPath("$.action").value("READ"))
				.andExpect(jsonPath("$.effect").value("ALLOW"));
	}

	@Test
	void nonAdminCannotCreatePolicy() throws Exception {
		String viewerToken = createUserAndLogin("viewer@blackwall.local", UserRole.VIEWER);

		mockMvc.perform(post("/api/v1/policies")
				.header("Authorization", "Bearer " + viewerToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "name": "Viewers can read agents",
						  "role": "VIEWER",
						  "resource": "agents",
						  "action": "read",
						  "effect": "ALLOW"
						}
						"""))
				.andExpect(status().isForbidden());
	}

	@Test
	void evaluatesAllowedPolicyForAuthenticatedRole() throws Exception {
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);

		policyRepository.save(new Policy(
				"Admins can read agents",
				UserRole.ADMIN,
				"AGENTS",
				"READ",
				PolicyEffect.ALLOW));

		mockMvc.perform(post("/api/v1/policies/evaluate")
				.header("Authorization", "Bearer " + adminToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "resource": "agents",
						  "action": "read"
						}
						"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.decision").value("ALLOWED"))
				.andExpect(jsonPath("$.role").value("ADMIN"))
				.andExpect(jsonPath("$.resource").value("AGENTS"))
				.andExpect(jsonPath("$.action").value("READ"))
				.andExpect(jsonPath("$.reason").value("Matched ALLOW policy"));
	}

	@Test
	void deniesWhenNoPolicyMatches() throws Exception {
		String viewerToken = createUserAndLogin("viewer@blackwall.local", UserRole.VIEWER);

		mockMvc.perform(post("/api/v1/policies/evaluate")
				.header("Authorization", "Bearer " + viewerToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "resource": "agents",
						  "action": "delete"
						}
						"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.decision").value("DENIED"))
				.andExpect(jsonPath("$.reason").value("No matching policy"));
	}

	@Test
	void adminCreatesAgentPolicyAndAgentEvaluatesAllowedAction() throws Exception {
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				passwordEncoder.encode("agent-secret-123")));

		mockMvc.perform(post("/api/v1/policies/agents")
				.header("Authorization", "Bearer " + adminToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "name": "Research agent can read docs",
						  "agentId": "%s",
						  "resource": "documents",
						  "action": "read",
						  "effect": "ALLOW"
						}
						""".formatted(agent.getId())))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.agentCode").value("research-agent-01"))
				.andExpect(jsonPath("$.resource").value("DOCUMENTS"))
				.andExpect(jsonPath("$.action").value("READ"))
				.andExpect(jsonPath("$.effect").value("ALLOW"));

		String agentToken = loginAgent("research-agent-01", "agent-secret-123");

		mockMvc.perform(post("/api/v1/agent-auth/policies/evaluate")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "resource": "documents",
						  "action": "read"
						}
						"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.decision").value("ALLOWED"))
				.andExpect(jsonPath("$.resource").value("DOCUMENTS"))
				.andExpect(jsonPath("$.action").value("READ"))
				.andExpect(jsonPath("$.reason").value("Matched agent ALLOW policy"));
	}

	@Test
	void quarantinedAgentTokenIsInvalidatedImmediately() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				passwordEncoder.encode("agent-secret-123")));
		agentPolicyRepository.save(new AgentPolicy(
				"Research agent can read docs",
				agent,
				"DOCUMENTS",
				"READ",
				PolicyEffect.ALLOW));
		String agentToken = loginAgent("research-agent-01", "agent-secret-123");
		agent.quarantine();
		agentRepository.save(agent);

		mockMvc.perform(post("/api/v1/agent-auth/policies/evaluate")
				.header("Authorization", "Bearer " + agentToken)
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "resource": "documents",
						  "action": "read"
						}
							"""))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.message").value("Invalid token"));
	}

	@Test
	void repeatedDeniedAgentPoliciesIncreaseRiskAndAutoQuarantine() throws Exception {
		Agent agent = agentRepository.save(new Agent(
				"research-agent-01",
				"Research Agent",
				"owner@blackwall.local",
				"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				passwordEncoder.encode("agent-secret-123")));
		String agentToken = loginAgent("research-agent-01", "agent-secret-123");

		for (int attempt = 0; attempt < 5; attempt++) {
			mockMvc.perform(post("/api/v1/agent-auth/policies/evaluate")
					.header("Authorization", "Bearer " + agentToken)
					.contentType(MediaType.APPLICATION_JSON)
					.content("""
							{
							  "resource": "documents",
							  "action": "delete"
							}
							"""))
					.andExpect(status().isOk())
					.andExpect(jsonPath("$.decision").value("DENIED"));
		}

		Agent updatedAgent = agentRepository.findById(agent.getId()).orElseThrow();
		org.assertj.core.api.Assertions.assertThat(updatedAgent.getStatus()).isEqualTo(com.blackwall.agent.AgentStatus.QUARANTINED);
		org.assertj.core.api.Assertions.assertThat(updatedAgent.getRiskScore()).isEqualTo(100);
		org.assertj.core.api.Assertions.assertThat(updatedAgent.getTrustScore()).isEqualTo(0);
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
				.andReturn()
				.getResponse()
				.getContentAsString();

		return JsonPath.read(response, "$.accessToken");
	}
}
