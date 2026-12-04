package com.Jwtapp.Jwt.dto;

import java.time.Instant;

public record AuthResponse(String username, String token, Instant expiresAt) {
}
