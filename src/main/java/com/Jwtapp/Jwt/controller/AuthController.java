package com.Jwtapp.Jwt.controller;

import com.Jwtapp.Jwt.dto.AuthResponse;
import com.Jwtapp.Jwt.dto.LoginRequest;
import com.Jwtapp.Jwt.dto.RegisterRequest;
import com.Jwtapp.Jwt.security.JwtAuthenticationFilter;
import com.Jwtapp.Jwt.service.AuthService;
import java.util.Map;
import java.time.Duration;
import java.time.Instant;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

	private final AuthService authService;

	public AuthController(AuthService authService) {
		this.authService = authService;
	}

	@PostMapping("/register")
	public ResponseEntity<Map<String, String>> register(@RequestBody RegisterRequest request) {
		authService.registerUser(request);
		return ResponseEntity.status(HttpStatus.CREATED)
				.body(Map.of("message", "User registered successfully"));
	}

	@PostMapping("/login")
	public ResponseEntity<AuthResponse> login(
			@RequestBody LoginRequest request,
			HttpServletRequest httpRequest) {
		AuthResponse authResponse = authService.loginUser(request);
		Duration maxAge = Duration.between(Instant.now(), authResponse.expiresAt());
		ResponseCookie cookie = ResponseCookie.from(JwtAuthenticationFilter.JWT_COOKIE_NAME, authResponse.token())
				.httpOnly(true)
				.secure(httpRequest.isSecure())
				.path("/")
				.maxAge(maxAge.isNegative() ? Duration.ZERO : maxAge)
				.sameSite("Lax")
				.build();
		return ResponseEntity.ok()
				.header(HttpHeaders.SET_COOKIE, cookie.toString())
				.body(authResponse);
	}
}
