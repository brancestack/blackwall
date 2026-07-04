package com.blackwall.security;

import java.time.Instant;
import java.util.Date;
import java.util.UUID;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.blackwall.user.User;
import com.blackwall.agent.Agent;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

@Service
public class JwtService {

	private final String issuer;
	private final SecretKey secretKey;
	private final long expirationMinutes;

	public JwtService(
			@Value("${blackwall.security.jwt.issuer}") String issuer,
			@Value("${blackwall.security.jwt.secret}") String secret,
			@Value("${blackwall.security.jwt.expiration-minutes}") long expirationMinutes) {
		this.issuer = issuer;
		this.secretKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secret));
		this.expirationMinutes = expirationMinutes;
	}

	public String generateToken(User user) {
		Instant now = Instant.now();
		Instant expiresAt = now.plusSeconds(expirationMinutes * 60);

		return Jwts.builder()
				.issuer(issuer)
				.subject(user.getId().toString())
				.claim("principalType", "USER")
				.claim("email", user.getEmail())
				.claim("role", user.getRole().name())
				.issuedAt(Date.from(now))
				.expiration(Date.from(expiresAt))
				.signWith(secretKey)
				.compact();
	}

	public String generateAgentToken(Agent agent) {
		Instant now = Instant.now();
		Instant expiresAt = now.plusSeconds(expirationMinutes * 60);

		return Jwts.builder()
				.issuer(issuer)
				.subject(agent.getId().toString())
				.claim("principalType", "AGENT")
				.claim("code", agent.getCode())
				.claim("role", "AGENT")
				.claim("securityVersion", agent.getSecurityVersion())
				.issuedAt(Date.from(now))
				.expiration(Date.from(expiresAt))
				.signWith(secretKey)
				.compact();
	}

	public JwtPrincipal parseToken(String token) {
		var claims = Jwts.parser()
				.verifyWith(secretKey)
				.requireIssuer(issuer)
				.build()
				.parseSignedClaims(token)
				.getPayload();

		String principalType = claims.get("principalType", String.class);

		if ("AGENT".equals(principalType)) {
			return new JwtAgent(
					UUID.fromString(claims.getSubject()),
					claims.get("code", String.class),
					claims.get("role", String.class),
					claims.get("securityVersion", Integer.class));
		}

		return new JwtUser(
				UUID.fromString(claims.getSubject()),
				claims.get("email", String.class),
				claims.get("role", String.class));
	}

	public sealed interface JwtPrincipal permits JwtUser, JwtAgent {
		String role();
	}

	public record JwtUser(UUID id, String email, String role) implements JwtPrincipal {
	}

	public record JwtAgent(UUID id, String code, String role, int securityVersion) implements JwtPrincipal {
	}
}
