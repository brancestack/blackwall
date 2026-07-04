package com.blackwall.auth;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.blackwall.audit.AuditEventType;
import com.blackwall.audit.AuditService;
import com.blackwall.auth.dto.AuthResponse;
import com.blackwall.auth.dto.LoginRequest;
import com.blackwall.common.exception.UnauthorizedException;
import com.blackwall.security.JwtService;
import com.blackwall.user.User;
import com.blackwall.user.UserRepository;
import com.blackwall.user.UserStatus;
import com.blackwall.user.dto.UserResponse;

@Service
public class AuthService {

	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;
	private final JwtService jwtService;
	private final AuditService auditService;

	public AuthService(
			UserRepository userRepository,
			PasswordEncoder passwordEncoder,
			JwtService jwtService,
			AuditService auditService) {
		this.userRepository = userRepository;
		this.passwordEncoder = passwordEncoder;
		this.jwtService = jwtService;
		this.auditService = auditService;
	}

	@Transactional
	public AuthResponse login(LoginRequest request) {
		String email = request.email().trim().toLowerCase();

		User user = userRepository.findByEmail(email)
				.orElseThrow(() -> new UnauthorizedException("Invalid credentials"));

		if (user.getStatus() != UserStatus.ACTIVE || !passwordEncoder.matches(request.password(), user.getPasswordHash())) {
			throw new UnauthorizedException("Invalid credentials");
		}

		auditService.record(
				AuditEventType.LOGIN_SUCCEEDED,
				user.getEmail(),
				"AUTH",
				"LOGIN",
				"{\"userId\":\"%s\",\"role\":\"%s\"}".formatted(user.getId(), user.getRole()));

		return new AuthResponse("Bearer", jwtService.generateToken(user), UserResponse.from(user));
	}
}
