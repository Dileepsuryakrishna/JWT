package com.Jwtapp.Jwt.util;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import java.time.Instant;
import java.util.Date;
import javax.crypto.SecretKey;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class JwtService {

	private final SecretKey signingKey;
	private final long expirationMillis;

	public JwtService(
			@Value("${jwt.secret}") String secret,
			@Value("${jwt.expiration-ms:3600000}") long expirationMillis) {
		this.signingKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secret));
		if (expirationMillis <= 0) {
			throw new IllegalArgumentException("JWT expiration must be greater than zero");
		}
		this.expirationMillis = expirationMillis;
	}

	public String generateToken(String username) {
		Instant issuedAt = Instant.now();
		Instant expiresAt = issuedAt.plusMillis(expirationMillis);

		return Jwts.builder()
				.subject(username)
				.issuedAt(Date.from(issuedAt))
				.expiration(Date.from(expiresAt))
				.signWith(signingKey)
				.compact();
	}

	public String extractUsername(String token) {
		return parseClaims(token).getSubject();
	}

	public Instant extractExpiration(String token) {
		Date expiration = parseClaims(token).getExpiration();
		if (expiration == null) {
			throw new JwtException("JWT is missing its expiration claim");
		}
		return expiration.toInstant();
	}

	public boolean isTokenValid(String token, String expectedUsername) {
		try {
			Claims claims = parseClaims(token);
			Date expiration = claims.getExpiration();
			return expectedUsername != null
					&& expectedUsername.equals(claims.getSubject())
					&& expiration != null
					&& expiration.toInstant().isAfter(Instant.now());
		} catch (JwtException | IllegalArgumentException exception) {
			return false;
		}
	}

	private Claims parseClaims(String token) {
		return Jwts.parser()
				.verifyWith(signingKey)
				.build()
				.parseSignedClaims(token)
				.getPayload();
	}
}
