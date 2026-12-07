package com.fliks.fliks.service;

import com.fliks.fliks.DTO.AuthResponseDTO;
import com.fliks.fliks.Entities.RefreshToken;
import com.fliks.fliks.Entities.User;
import com.fliks.fliks.Exceptions.CustomException;
import com.fliks.fliks.Repositories.RefreshTokenRepository;
import com.fliks.fliks.Repositories.UserRepository;
import com.fliks.fliks.Security.JwtTokenProvider;
import com.fliks.fliks.Security.RefreshTokenProvider;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;


@Service
@RequiredArgsConstructor
public class UserService {

    private final static String TOKEN_TYPE = "Bearer";
    private final Logger log = LoggerFactory.getLogger(UserService.class);
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenProvider jwtTokenProvider;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RefreshTokenProvider refreshTokenProvider;

    @Transactional
    public AuthResponseDTO signup(String userName, String userMail, String userPassword) {
        if (userRepository.existsByEmail(userMail)) {
            throw new CustomException("User already exists", HttpStatus.CONFLICT);
        }

        User savedUser = userRepository.save(new User(userName, userMail, passwordEncoder.encode(userPassword)));
        log.info("New user signed up with username: {}", savedUser.getUsername());
        return issueToken(savedUser, createRefreshToken(savedUser.getId(), UUID.randomUUID()));
    }

    @Transactional
    public AuthResponseDTO login(String userMail, String userPassword) {
        User user = userRepository.findByEmail(userMail)
                .orElseThrow(() -> new CustomException("Invalid email or password", HttpStatus.UNAUTHORIZED));

        if (!passwordEncoder.matches(userPassword, user.getPassword())) {
            throw new CustomException("Invalid email or password", HttpStatus.UNAUTHORIZED);
        }

        log.info("User logged in: {}", user.getUsername());
        return issueToken(user, createRefreshToken(user.getId(), UUID.randomUUID()));
    }

    private String createRefreshToken(int userId, UUID familyId) {
        String token = refreshTokenProvider.generateRefreshToken();
        RefreshToken refreshToken = new RefreshToken(
                userId,
                familyId,
                refreshTokenProvider.hashToken(token),
                Instant.now().plus(Duration.ofDays(30)),
                false
        );
        refreshTokenRepository.save(refreshToken);

        return token;
    }

    private String regenerateRefreshToken(String oldRawRefreshToken) {
        String hashedOldRefreshToken = refreshTokenProvider.hashToken(oldRawRefreshToken);
        RefreshToken oldRefreshToken = refreshTokenRepository.
                findByRefreshToken(hashedOldRefreshToken)
                .orElseThrow(() -> new CustomException("Invalid refresh token", HttpStatus.UNAUTHORIZED));

        UUID familyId = oldRefreshToken.getFamilyId();

        if (oldRefreshToken.isRevoked()) {
//            The user token might be compromised so we log him out of the device
//            TODO: fix
            log.info("Someone tried to use an invalid refresh token: {}", oldRawRefreshToken);
            refreshTokenRepository.revokeAllTokensByFamilyId(familyId);
            throw new CustomException("Invalid refresh token", HttpStatus.UNAUTHORIZED);
        }

        if (oldRefreshToken.isExpired()) {
            throw new CustomException("Invalid refresh token", HttpStatus.UNAUTHORIZED);
        }

        oldRefreshToken.setRevoked(true);

        return createRefreshToken(oldRefreshToken.getUserId(), familyId);
    }

    @Transactional
    public AuthResponseDTO refresh(String rawRefreshToken) {
        String hashedToken = refreshTokenProvider.hashToken(rawRefreshToken);
        RefreshToken refreshToken = refreshTokenRepository
                .findByRefreshToken(hashedToken)
                .orElseThrow(() -> new CustomException("Invalid refresh token", HttpStatus.UNAUTHORIZED));
        User user = userRepository
                .findById(refreshToken.getUserId())
//                This exception should never happen
                .orElseThrow(() -> new CustomException("User with this token doesn't exist", HttpStatus.UNAUTHORIZED));

        String newRefreshToken = regenerateRefreshToken(rawRefreshToken);

        return issueToken(user, newRefreshToken);
    }

    /** Temp method for dev TODO: remove*/
    public String getId(String token) {
        log.info("Getting user id from token: {}", token);
        return jwtTokenProvider.getUuid(token);
    }

    @Transactional(readOnly = true)
    public int countUsers() {
        return userRepository.findAll().size();
    }

    private AuthResponseDTO issueToken(User user, String refreshToken) {
        String accessToken = jwtTokenProvider.createToken(user.getUuid().toString());
        return new AuthResponseDTO(accessToken, refreshToken, TOKEN_TYPE, jwtTokenProvider.getExpirationInSeconds());
    }

}