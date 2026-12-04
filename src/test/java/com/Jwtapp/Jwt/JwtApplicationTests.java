package com.Jwtapp.Jwt;

import com.Jwtapp.Jwt.entity.AppUser;
import com.Jwtapp.Jwt.repository.UserRepository;
import com.Jwtapp.Jwt.security.JwtAuthenticationFilter;
import com.Jwtapp.Jwt.util.JwtService;
import jakarta.servlet.http.Cookie;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class JwtApplicationTests {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private UserRepository userRepository;

	@Autowired
	private JwtService jwtService;

	@Test
	void contextLoads() {
	}

	@Test
	@Transactional
	void protectedProfileAcceptsValidJwtCookie() throws Exception {
		String username = "cookie-user-" + UUID.randomUUID();
		AppUser user = new AppUser();
		user.setUsername(username);
		user.setPassword("test-password");
		userRepository.save(user);

		String token = jwtService.generateToken(username);
		mockMvc.perform(get("/api/user/profile")
						.cookie(new Cookie(JwtAuthenticationFilter.JWT_COOKIE_NAME, token)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.username").value(username));
	}

	@Test
	void protectedProfileRejectsMissingJwtCookie() throws Exception {
		mockMvc.perform(get("/api/user/profile"))
				.andExpect(status().isUnauthorized());
	}

}
