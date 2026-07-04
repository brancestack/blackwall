package com.blackwall.security;

import java.io.IOException;
import java.util.List;

import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.blackwall.agent.AgentRepository;

import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

	private static final String BEARER_PREFIX = "Bearer ";

	private final JwtService jwtService;
	private final AgentRepository agentRepository;

	public JwtAuthenticationFilter(JwtService jwtService, AgentRepository agentRepository) {
		this.jwtService = jwtService;
		this.agentRepository = agentRepository;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain) throws ServletException, IOException {
		String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);

		if (authorization == null || !authorization.startsWith(BEARER_PREFIX)) {
			filterChain.doFilter(request, response);
			return;
		}

		String token = authorization.substring(BEARER_PREFIX.length());

		try {
			JwtService.JwtPrincipal principal = jwtService.parseToken(token);
			validateAgentTokenVersion(principal);
			var authorities = List.of(new SimpleGrantedAuthority("ROLE_" + principal.role()));
			var authentication = new UsernamePasswordAuthenticationToken(principal, null, authorities);

			SecurityContextHolder.getContext().setAuthentication(authentication);
			filterChain.doFilter(request, response);
		} catch (JwtException | IllegalArgumentException exception) {
			SecurityContextHolder.clearContext();
			response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
			response.setContentType("application/json");
			response.getWriter().write("{\"message\":\"Invalid token\"}");
		}
	}

	private void validateAgentTokenVersion(JwtService.JwtPrincipal principal) {
		if (principal instanceof JwtService.JwtAgent agentPrincipal) {
			var agent = agentRepository.findById(agentPrincipal.id())
					.orElseThrow(() -> new IllegalArgumentException("Invalid agent token"));

			if (agent.getSecurityVersion() != agentPrincipal.securityVersion()) {
				throw new IllegalArgumentException("Stale agent token");
			}
		}
	}
}
