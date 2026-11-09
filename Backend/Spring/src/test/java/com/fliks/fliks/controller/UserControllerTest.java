package com.fliks.fliks.controller;


import com.fliks.fliks.DTO.AuthResponseDTO;
import com.fliks.fliks.DTO.RefreshTokenRequestDTO;
import com.fliks.fliks.DTO.UserDataDTO;
import com.fliks.fliks.DTO.UserLoginDataDTO;
import com.fliks.fliks.Exceptions.CustomException;
import com.fliks.fliks.Repositories.RefreshTokenRepository;
import com.fliks.fliks.service.UserService;
import com.fliks.fliks.helper.TestDataFactory;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.CacheManager;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import tools.jackson.databind.ObjectMapper;

import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(UserController.class)
public class UserControllerTest {
    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @MockitoBean
    private UserService userService;

    @MockitoBean
    private CacheManager cacheManager;

    private final String mainPath = "/api/users";

    @Nested
    class SignupTests {

        private final String path =  mainPath + "/signup";

        @Test
        void signup_ValidRequest_ReturnsCreated() throws Exception {
            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(TestDataFactory.signupRequest())))
                    .andExpect(status().isCreated());

            verify(userService).signup(any(String.class), any(String.class), any(String.class));
        }

        @Test
        void signup_InvalidEmail_ReturnsBadRequest() throws Exception {

            UserDataDTO request = new UserDataDTO(
                    "test1234",
                    "invalid-email",
                    "Password123!"
            );

            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isBadRequest());

            verifyNoInteractions(userService);
        }

        @Test
        void signup_MissingPassword_ReturnsBadRequest() throws Exception {

            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                            {
                                "username": "test1234",
                                "email": "test@example.com"
                            }
                            """))
                    .andExpect(status().isBadRequest());

            verifyNoInteractions(userService);
        }

        @Test
        void signup_MissingUsername_ReturnsBadRequest() throws Exception {
            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                            {
                                "email": "test@example.com",
                                "password": "Password123!"
                            }
                            """))
                    .andExpect(status().isBadRequest());

            verifyNoInteractions(userService);
        }

        @Test
        void signup_TooShortPassword_ReturnsBadRequest() throws Exception {
            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                            {
                                "username": "test1234",
                                "email": "test@example.com",
                                "password": "P123!"
                            }
                            """))
                    .andExpect(status().isBadRequest());

            verifyNoInteractions(userService);
        }
    }

    @Nested
    class LoginTests {

        private final String path = mainPath + "/login";

        @Test
        void login_ValidCredentials_ReturnsTokens() throws Exception {

            UserLoginDataDTO request = new UserLoginDataDTO(
                    "test@example.com",
                    "Password123!"
            );

            AuthResponseDTO response = new AuthResponseDTO(
                    "access-token",
                    "refresh-token",
                    "Bearer",
                    0
            );

            when(userService.login(
                    request.email(),
                    request.password()
            )).thenReturn(response);

            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken").value("access-token"))
                    .andExpect(jsonPath("$.refreshToken").value("refresh-token"))
                    .andExpect(jsonPath("$.tokenType").value("Bearer"))
                    .andExpect(jsonPath("$.expiresIn").value(0));
        }

        @Test
        void login_InvalidCredentials_ReturnsUnauthorized() throws Exception {

            UserLoginDataDTO request = new UserLoginDataDTO(
                    "test@example.com",
                    "WrongPassword!"
            );

            when(userService.login(
                    request.email(),
                    request.password()
            )).thenThrow(new CustomException("Invalid email or password", HttpStatus.UNAUTHORIZED));

            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isUnauthorized());
        }

        @Test
        void login_InvalidEmail_ReturnsBadRequest() throws Exception {

            UserLoginDataDTO request = new UserLoginDataDTO(
                    "invalid-email",
                    "Password123!"
            );

            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isBadRequest());

            verifyNoInteractions(userService);
        }
    }

    @Nested
    class RefreshTests {

        private final String path = mainPath + "/refresh";

        @Test
        void refresh_ValidToken_ReturnsNewTokens() throws Exception {

            RefreshTokenRequestDTO request =
                    new RefreshTokenRequestDTO("old-refresh-token");

            AuthResponseDTO response = new AuthResponseDTO(
                    "access-token",
                    "refresh-token",
                    "Bearer",
                    0
            );

            when(userService.refresh("old-refresh-token"))
                    .thenReturn(response);

            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accessToken").value("access-token"))
                    .andExpect(jsonPath("$.refreshToken").value("refresh-token"))
                    .andExpect(jsonPath("$.tokenType").value("Bearer"))
                    .andExpect(jsonPath("$.expiresIn").value(0));
        }

        @Test
        void refresh_InvalidToken_ReturnsUnauthorized() throws Exception {

            RefreshTokenRequestDTO request =
                    new RefreshTokenRequestDTO("invalid-token");

            when(userService.refresh("invalid-token"))
                    .thenThrow(new CustomException("Invalid refresh token", HttpStatus.UNAUTHORIZED));

            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isUnauthorized());
        }

        @Test
        void refresh_MissingToken_ReturnsBadRequest() throws Exception {

            mockMvc.perform(post(path)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{}"))
                    .andExpect(status().isBadRequest());

            verifyNoInteractions(userService);
        }
    }
}
