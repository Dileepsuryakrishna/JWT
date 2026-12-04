package com.Jwtapp.Jwt.security;

import com.Jwtapp.Jwt.entity.AppUser;
import com.Jwtapp.Jwt.repository.UserRepository;
import com.Jwtapp.Jwt.util.JwtService;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.Cookie;
import java.io.IOException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.filter.OncePerRequestFilter;

public class JwtAuthenticationFilter extends OncePerRequestFilter {

	public static final String JWT_COOKIE_NAME = "jwt";

	private static final Logger logger = LoggerFactory.getLogger(JwtAuthenticationFilter.class);

	private final JwtService jwtService;
	private final UserRepository userRepository;

	public JwtAuthenticationFilter(JwtService jwtService, UserRepository userRepository) {
		this.jwtService = jwtService;
		this.userRepository = userRepository;
	}

	@Override
	protected void doFilterInternal(
			HttpServletRequest request,
			HttpServletResponse response,
			FilterChain filterChain) throws ServletException, IOException {
		String token = extractBearerToken(request);
		if (token == null) {
			token = extractCookieToken(request);
		}
		if (token != null && !token.isEmpty()) {
			authenticate(token);
		}

		filterChain.doFilter(request, response);
	}

	private String extractBearerToken(HttpServletRequest request) {
		String authorizationHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
		if (authorizationHeader != null && authorizationHeader.startsWith("Bearer ")) {
			String token = authorizationHeader.substring(7).trim();
			return token.isEmpty() ? null : token;
		}
		return null;
	}

	private String extractCookieToken(HttpServletRequest request) {
		Cookie[] cookies = request.getCookies();
		if (cookies == null) {
			return null;
		}
		for (Cookie cookie : cookies) {
			if (JWT_COOKIE_NAME.equals(cookie.getName())) {
				return cookie.getValue() == null ? null : cookie.getValue().trim();
			}
		}
		return null;
	}

	private void authenticate(String token) {
		try {
			String username = jwtService.extractUsername(token);
			if (username == null || username.isBlank()) {
				return;
			}

			AppUser appUser = userRepository.findByUsername(username).orElse(null);
			if (appUser == null || !jwtService.isTokenValid(token, appUser.getUsername())) {
				return;
			}

			UserDetails userDetails = User.withUsername(appUser.getUsername())
					.password("")
					.authorities("ROLE_USER")
					.build();
			UsernamePasswordAuthenticationToken authentication =
					new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
			SecurityContextHolder.getContext().setAuthentication(authentication);
		} catch (JwtException | IllegalArgumentException exception) {
			logger.debug("Bearer token validation failed");
		}
	}
}
