package com.blackwall.audit;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.not;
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

import com.blackwall.policy.PolicyRepository;
import com.blackwall.user.User;
import com.blackwall.user.UserRepository;
import com.blackwall.user.UserRole;
import com.jayway.jsonpath.JsonPath;

@SpringBootTest
@AutoConfigureMockMvc
class AuditControllerIntegrationTest {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private PolicyRepository policyRepository;

	@Autowired
	private AuditEventRepository auditEventRepository;

	@Autowired
	private PasswordEncoder passwordEncoder;

	@BeforeEach
	void cleanDatabase() {
		auditEventRepository.deleteAll();
		policyRepository.deleteAll();
		userRepository.deleteAll();
	}

	@Test
	void adminListsAuditEventsWithHashChain() throws Exception {
		String adminToken = createUserAndLogin("admin@blackwall.local", UserRole.ADMIN);

		mockMvc.perform(get("/api/v1/audit-events")
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(1)))
				.andExpect(jsonPath("$[0].type").value("LOGIN_SUCCEEDED"))
				.andExpect(jsonPath("$[0].previousHash").value(AuditService.GENESIS_HASH))
				.andExpect(jsonPath("$[0].eventHash", not(AuditService.GENESIS_HASH)));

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
				.andExpect(jsonPath("$.decision").value("DENIED"));

		mockMvc.perform(get("/api/v1/audit-events")
				.header("Authorization", "Bearer " + adminToken))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$", hasSize(2)))
				.andExpect(jsonPath("$[0].type").value("POLICY_EVALUATED"))
				.andExpect(jsonPath("$[0].previousHash").exists())
				.andExpect(jsonPath("$[1].type").value("LOGIN_SUCCEEDED"));
	}

	@Test
	void nonAdminCannotListAuditEvents() throws Exception {
		String viewerToken = createUserAndLogin("viewer@blackwall.local", UserRole.VIEWER);

		mockMvc.perform(get("/api/v1/audit-events")
				.header("Authorization", "Bearer " + viewerToken))
				.andExpect(status().isForbidden());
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
}
