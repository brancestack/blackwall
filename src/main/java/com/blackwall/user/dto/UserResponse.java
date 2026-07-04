package com.blackwall.user.dto;

import java.time.Instant;
import java.util.UUID;

import com.blackwall.user.User;
import com.blackwall.user.UserRole;
import com.blackwall.user.UserStatus;

public record UserResponse(
		UUID id,
		String name,
		String email,
		UserRole role,
		UserStatus status,
		Instant createdAt) {

	public static UserResponse from(User user) {
		return new UserResponse(
				user.getId(),
				user.getName(),
				user.getEmail(),
				user.getRole(),
				user.getStatus(),
				user.getCreatedAt());
	}
}
