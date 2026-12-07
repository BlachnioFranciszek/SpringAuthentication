package com.fliks.fliks.integration;




import com.fliks.fliks.DTO.AuthResponseDTO;
import com.fliks.fliks.DTO.UserDataDTO;
import com.fliks.fliks.DTO.UserLoginDataDTO;
import com.fliks.fliks.Entities.User;
import com.fliks.fliks.Repositories.RefreshTokenRepository;
import com.fliks.fliks.Repositories.UserRepository;
import com.fliks.fliks.Security.JwtTokenProvider;
import com.fliks.fliks.helper.TestDataFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Transactional
public class AuthenticationIntegrationTest extends IntegrationTestBase {
    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private JwtTokenProvider jwtTokenProvider;

    @Nested
    class SignupTests {
        @Test
        void signup_ValidRequest_PersistsUser() throws Exception {

            UserDataDTO request = TestDataFactory.signupRequest();

            String email = request.email();
            String password = request.password();

            mockMvc.perform(post(TestDataFactory.signUpPath)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isCreated());

            User user = userRepository.findByEmail(email)
                    .orElseThrow();

            assertTrue(passwordEncoder.matches(
                    password,
                    user.getPassword()
            ));

            assertNotEquals(password, user.getPassword());
        }

        @Test
        void signup_DuplicateEmail_ReturnsConflict() throws Exception {

            UserDataDTO request = TestDataFactory.signupRequest();

            mockMvc.perform(post(TestDataFactory.signUpPath)
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(request)));

            mockMvc.perform(post(TestDataFactory.signUpPath)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isConflict());

            assertEquals(
                    1,
                    userRepository.count()
            );
        }
    }

    @Nested
    class LoginTests {
        @BeforeEach
        void setUp() {
            User user = TestDataFactory.user();
            user.setPassword(passwordEncoder.encode(user.getPassword()));
            userRepository.save(user);
        }

        @Test
        void login_ValidCredentials_ReturnsValidTokens() throws Exception {

            UserLoginDataDTO request = TestDataFactory.loginRequest();

            MvcResult result = mockMvc.perform(post(TestDataFactory.loginPath)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken").exists())
                    .andExpect(jsonPath("$.refreshToken").exists())
                    .andExpect(jsonPath("$.tokenType").exists())
                    .andExpect(jsonPath("$.expiresIn").exists())
                    .andReturn();

            AuthResponseDTO response = objectMapper.readValue(
                    result.getResponse().getContentAsString(),
                    AuthResponseDTO.class
            );

            assertNotNull(response.accessToken());
            assertNotNull(response.refreshToken());

            assertTrue(jwtTokenProvider.validateToken(response.accessToken()));
        }

        @Test
        void login_WrongPassword_ReturnsUnauthorized() throws Exception {

            UserLoginDataDTO request =
                    new UserLoginDataDTO(
                            "test@example.com",
                            "WrongPassword!"
                    );

            mockMvc.perform(post(TestDataFactory.loginPath)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isUnauthorized());
        }
    }
}
