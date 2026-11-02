package com.fliks.fliks.Services;

import com.fliks.fliks.DTO.AuthResponseDTO;
import com.fliks.fliks.Entities.User;
import com.fliks.fliks.Exceptions.CustomException;
import com.fliks.fliks.Repositories.UserRepository;
import com.fliks.fliks.Security.JwtTokenProvider;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;


@Service
@RequiredArgsConstructor
public class UserService {

    private final static String TOKEN_TYPE = "Bearer";
    private final Logger log = LoggerFactory.getLogger(UserService.class);
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenProvider jwtTokenProvider;

    @Transactional
    public AuthResponseDTO signup(String userName, String userMail, String userPassword) {
        if (userRepository.existsByEmail(userMail)) {
            throw new CustomException("User already exists", HttpStatus.UNPROCESSABLE_CONTENT);
        }

        User savedUser = userRepository.save(new User(userName, userMail, passwordEncoder.encode(userPassword)));
        log.info("New user signed up with username: {}", savedUser.getUsername());
        return issueToken(savedUser);
    }

    @Transactional
    public AuthResponseDTO login(String userMail, String userPassword) {
        User user = userRepository.findByEmail(userMail);

        if (user == null || !passwordEncoder.matches(userPassword, user.getPassword())) {
            throw new CustomException("Invalid email or password", HttpStatus.UNAUTHORIZED);
        }

        log.info("User logged in: {}", user.getUsername());
        return issueToken(user);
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

    private AuthResponseDTO issueToken(User user) {
        String accessToken = jwtTokenProvider.createToken(user.getUuid().toString());
        String refreshToken = ""; // TODO: implement later
        return new AuthResponseDTO(accessToken, refreshToken, TOKEN_TYPE, jwtTokenProvider.getExpirationInSeconds());
    }

}