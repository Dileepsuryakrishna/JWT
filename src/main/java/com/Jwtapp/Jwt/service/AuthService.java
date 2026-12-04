package com.Jwtapp.Jwt.service;

import com.Jwtapp.Jwt.dto.AuthResponse;
import com.Jwtapp.Jwt.dto.LoginRequest;
import com.Jwtapp.Jwt.dto.RegisterRequest;
import com.Jwtapp.Jwt.entity.AppUser;
import com.Jwtapp.Jwt.repository.UserRepository;
import com.Jwtapp.Jwt.util.JwtService;
import java.util.Objects;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AuthService {

	private final UserRepository userRepository;
	private final JwtService jwtService;

	public AuthService(UserRepository userRepository, JwtService jwtService) {
		this.userRepository = userRepository;
		this.jwtService = jwtService;
	}

	public void registerUser(RegisterRequest request) {
		if (request == null) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Request body is required");
		}
		validateCredentials(request.username(), request.password());

		if (userRepository.existsByUsername(request.username())) {
			throw new ResponseStatusException(HttpStatus.CONFLICT, "Username is already registered");
		}

		AppUser user = new AppUser();
		user.setUsername(request.username());
		user.setPassword(request.password());
		userRepository.save(user);
	}

	public AuthResponse loginUser(LoginRequest request) {
		if (request == null) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Request body is required");
		}
		validateCredentials(request.username(), request.password());

		AppUser user = userRepository.findByUsername(request.username())
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid username or password"));

		if (!Objects.equals(user.getPassword(), request.password())) {
			throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid username or password");
		}

		String token = jwtService.generateToken(user.getUsername());
		return new AuthResponse(user.getUsername(), token, jwtService.extractExpiration(token));
	}

	private void validateCredentials(String username, String password) {
		if (username == null || username.isBlank() || password == null || password.isBlank()) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Username and password must not be blank");
		}
	}
}
