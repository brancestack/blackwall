package com.blackwall.user;

import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class UserControllerIntegrationTest {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private UserRepository userRepository;

	@BeforeEach
	void cleanDatabase() {
		userRepository.deleteAll();
	}

	@Test
	void createsUserWithEncodedPassword() throws Exception {
		mockMvc.perform(post("/api/v1/users")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "name": "Admin Blackwall",
						  "email": "ADMIN@BLACKWALL.LOCAL",
						  "password": "blackwall123",
						  "role": "ADMIN"
						}
						"""))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.id").exists())
				.andExpect(jsonPath("$.name").value("Admin Blackwall"))
				.andExpect(jsonPath("$.email").value("admin@blackwall.local"))
				.andExpect(jsonPath("$.role").value("ADMIN"))
				.andExpect(jsonPath("$.status").value("ACTIVE"))
				.andExpect(jsonPath("$.passwordHash").doesNotExist());

		User user = userRepository.findByEmail("admin@blackwall.local").orElseThrow();

		org.assertj.core.api.Assertions.assertThat(user.getPasswordHash())
				.isNotEqualTo("blackwall123")
				.startsWith("$2");
	}

	@Test
	void rejectsInvalidUserPayload() throws Exception {
		mockMvc.perform(post("/api/v1/users")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{
						  "name": "",
						  "email": "invalid-email",
						  "password": "short",
						  "role": null
						}
						"""))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.message").value("Validation failed"))
				.andExpect(jsonPath("$.fields.email").exists())
				.andExpect(jsonPath("$.fields.password").exists())
				.andExpect(jsonPath("$.fields.role").exists());
	}

	@Test
	void rejectsDuplicatedEmail() throws Exception {
		String payload = """
				{
				  "name": "Admin Blackwall",
				  "email": "admin@blackwall.local",
				  "password": "blackwall123",
				  "role": "ADMIN"
				}
				""";

		mockMvc.perform(post("/api/v1/users")
				.contentType(MediaType.APPLICATION_JSON)
				.content(payload))
				.andExpect(status().isCreated());

		mockMvc.perform(post("/api/v1/users")
				.contentType(MediaType.APPLICATION_JSON)
				.content(payload))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.message", startsWith("Email already registered")))
				.andExpect(jsonPath("$.fields", not(org.hamcrest.Matchers.hasKey("email"))));
	}
}
