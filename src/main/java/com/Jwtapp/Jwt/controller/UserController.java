package com.Jwtapp.Jwt.controller;

import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/user")
public class UserController {

	@GetMapping("/profile")
	public ResponseEntity<Map<String, String>> profile(@AuthenticationPrincipal UserDetails userDetails) {
		return ResponseEntity.ok(Map.of(
				"message", "Authenticated successfully",
				"username", userDetails.getUsername()));
	}
}
