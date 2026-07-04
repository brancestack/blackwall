package com.blackwall.auth.dto;

import com.blackwall.user.dto.UserResponse;

public record AuthResponse(
		String tokenType,
		String accessToken,
		UserResponse user) {
}
