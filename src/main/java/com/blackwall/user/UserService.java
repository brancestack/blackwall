package com.blackwall.user;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.blackwall.audit.AuditEventType;
import com.blackwall.audit.AuditService;
import com.blackwall.user.dto.CreateUserRequest;

@Service
public class UserService {

	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;
	private final AuditService auditService;

	public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder, AuditService auditService) {
		this.userRepository = userRepository;
		this.passwordEncoder = passwordEncoder;
		this.auditService = auditService;
	}

	@Transactional
	public User create(CreateUserRequest request) {
		String email = request.email().trim().toLowerCase();

		if (userRepository.existsByEmail(email)) {
			throw new IllegalArgumentException("Email already registered");
		}

		User user = new User(
				request.name().trim(),
				email,
				passwordEncoder.encode(request.password()),
				request.role());

		User savedUser = userRepository.save(user);

		auditService.record(
				AuditEventType.USER_CREATED,
				email,
				"USER",
				"CREATE",
				"{\"userId\":\"%s\",\"role\":\"%s\"}".formatted(savedUser.getId(), savedUser.getRole()));

		return savedUser;
	}
}
