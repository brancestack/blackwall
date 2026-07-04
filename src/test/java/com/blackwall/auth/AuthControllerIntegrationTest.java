package com.blackwall.auth;

import static org.hamcrest.Matchers.startsWith;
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

import com.blackwall.user.User;
import com.blackwall.user.UserRepository;
import com.blackwall.user.UserRole;
import com.jayway.jsonpath.JsonPath;

@SpringBootTest
@AutoConfigureMockMvc
class AuthControllerIntegrationTest {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private PasswordEncoder passwordEncoder;

	@BeforeEach
	void cleanDatabase() {
		userRepository.deleteAll();
	}

	@Test
	void logsInWithValidCredentials() throws Exception {
		userRepository.save(new User(
				"Admin Blackwall",
				"admin@blackwall.local",
				passwordEncoder.encode("blackwall123"),
				UserRole.ADMIN));

		mockMvc.perform(post("/api/v1/auth/login")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "email": "ADMIN@BLACKWALL.LOCAL",
						  "password": "blackwall123"
						}
						"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.tokenType").value("Bearer"))
				.andExpect(jsonPath("$.accessToken", startsWith("eyJ")))
				.andExpect(jsonPath("$.user.email").value("admin@blackwall.local"))
				.andExpect(jsonPath("$.user.role").value("ADMIN"));
	}

	@Test
	void rejectsInvalidCredentials() throws Exception {
		userRepository.save(new User(
				"Admin Blackwall",
				"admin@blackwall.local",
				passwordEncoder.encode("blackwall123"),
				UserRole.ADMIN));

		mockMvc.perform(post("/api/v1/auth/login")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "email": "admin@blackwall.local",
						  "password": "wrong-password"
						}
						"""))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.message").value("Invalid credentials"));
	}

	@Test
	void returnsAuthenticatedUserFromBearerToken() throws Exception {
		userRepository.save(new User(
				"Admin Blackwall",
				"admin@blackwall.local",
				passwordEncoder.encode("blackwall123"),
				UserRole.ADMIN));

		String loginResponse = mockMvc.perform(post("/api/v1/auth/login")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "email": "admin@blackwall.local",
						  "password": "blackwall123"
						}
						"""))
				.andExpect(status().isOk())
				.andReturn()
				.getResponse()
				.getContentAsString();

		String token = JsonPath.read(loginResponse, "$.accessToken");

		mockMvc.perform(get("/api/v1/auth/me")
				.header("Authorization", "Bearer " + token))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.email").value("admin@blackwall.local"))
				.andExpect(jsonPath("$.role").value("ADMIN"));
	}

	@Test
	void rejectsMeWithoutBearerToken() throws Exception {
		mockMvc.perform(get("/api/v1/auth/me"))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.message").value("Authentication required"));
	}
}
