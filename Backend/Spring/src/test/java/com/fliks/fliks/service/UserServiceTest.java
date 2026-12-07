package com.fliks.fliks.service;

import com.fliks.fliks.DTO.AuthResponseDTO;
import com.fliks.fliks.DTO.UserDataDTO;
import com.fliks.fliks.Entities.RefreshToken;
import com.fliks.fliks.Entities.User;
import com.fliks.fliks.Exceptions.CustomException;
import com.fliks.fliks.Repositories.RefreshTokenRepository;
import com.fliks.fliks.Repositories.UserRepository;
import com.fliks.fliks.Security.JwtTokenProvider;
import com.fliks.fliks.Security.RefreshTokenProvider;
import com.fliks.fliks.helper.TestDataFactory;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
public class UserServiceTest {
    @Mock
    private UserRepository userRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private RefreshTokenProvider refreshTokenProvider;

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @Mock
    private JwtTokenProvider jwtTokenProvider;

    @InjectMocks
    private UserService userService;

    @Nested
    class SignupTests {
        @Test
        void signup_ValidData_CreatesUser() {
            UserDataDTO request = TestDataFactory.signupRequest();

            when(userRepository.existsByEmail(request.email()))
                    .thenReturn(false);

            when(passwordEncoder.encode(request.password()))
                    .thenReturn("hashed-password");

            when(userRepository.save(any(User.class)))
                    .thenAnswer(invocationOnMock -> invocationOnMock.getArgument(0));

            userService.signup(request.username(), request.email(),  request.password());

            ArgumentCaptor<User> captor =
                    ArgumentCaptor.forClass(User.class);

            verify(userRepository).save(captor.capture());

            User savedUser = captor.getValue();

            assertEquals("test@example.com", savedUser.getEmail());
            assertEquals("hashed-password", savedUser.getPassword());

            verify(passwordEncoder).encode("Password123!");
        }

        @Test
        void signup_EmailAlreadyExists_ThrowsException() {

            UserDataDTO request = TestDataFactory.signupRequest();

            when(userRepository.existsByEmail(request.email()))
                    .thenReturn(true);

            assertThrows(
                    CustomException.class,
                    () -> userService.signup(request.username(), request.email(), request.password())
            );

            verify(userRepository, never()).save(any());
            verifyNoInteractions(passwordEncoder);
        }
    }

    @Nested
    class LoginTests {
        @Test
        void login_ValidCredentials_ReturnsTokens() {

            User user = TestDataFactory.user();

            when(userRepository.findByEmail("test@example.com"))
                    .thenReturn(Optional.of(user));

            when(passwordEncoder.matches(
                    "Password123!",
                    user.getPassword()
            )).thenReturn(true);

            when(jwtTokenProvider.createToken(user.getUuid().toString()))
                    .thenReturn("access-token");

            when(refreshTokenProvider.generateRefreshToken())
                    .thenReturn("refresh-token");

            AuthResponseDTO result = userService.login(
                    "test@example.com",
                    "Password123!"
            );

            assertEquals("access-token", result.accessToken());
            assertEquals("refresh-token", result.refreshToken());
        }

        @Test
        void login_WrongPassword_ThrowsException() {

            User user = TestDataFactory.user();

            when(userRepository.findByEmail("test@example.com"))
                    .thenReturn(Optional.of(user));

            when(passwordEncoder.matches(
                    "WrongPassword!",
                    user.getPassword()
            )).thenReturn(false);

            assertThrows(
                    CustomException.class,
                    () -> userService.login(
                            "test@example.com",
                            "WrongPassword!"
                    )
            );

            verifyNoInteractions(jwtTokenProvider);
            verifyNoInteractions(refreshTokenProvider);
        }

        @Test
        void login_UnknownUser_ThrowsException() {

            when(userRepository.findByEmail("unknown@example.com"))
                    .thenReturn(Optional.empty());

            assertThrows(
                    CustomException.class,
                    () -> userService.login(
                            "unknown@example.com",
                            "Password123!"
                    )
            );

            verifyNoInteractions(passwordEncoder);
            verifyNoInteractions(jwtTokenProvider);
            verifyNoInteractions(refreshTokenProvider);
        }
    }

    @Nested
    class RefreshTests {
        @Test
        void refresh_ValidToken_RotatesToken() {

            User user = TestDataFactory.user();

            RefreshToken oldToken = new RefreshToken(
                    user.getId(),
                    UUID.randomUUID(),
                    "old-hash",
                    Instant.now().plus(Duration.ofDays(30)),
                    false
            );

            when(userRepository.findById(user.getId()))
                    .thenReturn(Optional.of(user));

            when(refreshTokenProvider.hashToken("old-token"))
                    .thenReturn("old-hash");

            when(refreshTokenRepository.findByRefreshToken("old-hash"))
                    .thenReturn(Optional.of(oldToken));

            when(jwtTokenProvider.createToken(user.getUuid().toString()))
                    .thenReturn("new-access-token");

            AuthResponseDTO result =
                    userService.refresh("old-token");

            assertNotNull(result);
            assertEquals("new-access-token", result.accessToken());
            assertTrue(oldToken.isRevoked());

            verify(refreshTokenRepository, atLeastOnce()).save(any());
        }

        @Test
        void refresh_TokenWithNoUser_ThrowsException() {
            User user = TestDataFactory.user();

            RefreshToken oldToken = new RefreshToken(
                    user.getId(),
                    UUID.randomUUID(),
                    "old-hash",
                    Instant.now().plus(Duration.ofDays(30)),
                    false
            );

            when(userRepository.findById(user.getId()))
                    .thenReturn(Optional.empty());

            when(refreshTokenProvider.hashToken("no-user-token"))
                    .thenReturn("no-user-hash");

            when(refreshTokenRepository.findByRefreshToken("no-user-hash"))
                    .thenReturn(Optional.of(oldToken));

            assertThrows(
                    CustomException.class,
                    () -> userService.refresh("no-user-token")
            );
        }

        @Test
        void refresh_ExpiredToken_ThrowsException() {

            User user = TestDataFactory.user();

            RefreshToken token = new RefreshToken(
                    user.getId(),
                    UUID.randomUUID(),
                    "expired-hash",
                    Instant.now().minusSeconds(60),
                    false
            );

            when(userRepository.findById(user.getId()))
                    .thenReturn(Optional.of(user));

            when(refreshTokenProvider.hashToken("expired-token"))
                    .thenReturn("expired-hash");

            when(refreshTokenRepository.findByRefreshToken("expired-hash"))
                    .thenReturn(Optional.of(token));

            assertThrows(
                    CustomException.class,
                    () -> userService.refresh("expired-token")
            );
        }

        @Test
        void refresh_RevokedToken_ThrowsException() {

            User user = TestDataFactory.user();

            UUID familyId = UUID.randomUUID();

            RefreshToken token = new RefreshToken(
                    user.getId(),
                    familyId,
                    "revoked-hash",
                    Instant.now().plus(Duration.ofDays(30)),
                    true
            );

            when(userRepository.findById(user.getId()))
                    .thenReturn(Optional.of(user));

            when(refreshTokenProvider.hashToken("revoked-token"))
                    .thenReturn("revoked-hash");

            when(refreshTokenRepository.findByRefreshToken("revoked-hash"))
                    .thenReturn(Optional.of(token));

            assertThrows(
                    CustomException.class,
                    () -> userService.refresh("revoked-token")
            );

            verify(refreshTokenRepository)
                    .revokeAllTokensByFamilyId(familyId);
        }

        @Test
        void refresh_UnknownToken_ThrowsException() {

            when(refreshTokenProvider.hashToken("unknown-token"))
                    .thenReturn("unknown-hash");

            when(refreshTokenRepository.findByRefreshToken("unknown-hash"))
                    .thenReturn(Optional.empty());

            assertThrows(
                    CustomException.class,
                    () -> userService.refresh("unknown-token")
            );
        }
    }
}

