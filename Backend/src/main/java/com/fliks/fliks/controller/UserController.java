package com.fliks.fliks.controller;

import com.fliks.fliks.DTO.AuthResponseDTO;
import com.fliks.fliks.DTO.RefreshTokenRequestDTO;
import com.fliks.fliks.DTO.UserDataDTO;
import com.fliks.fliks.DTO.UserLoginDataDTO;
import com.fliks.fliks.service.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
public class UserController {

    private final UserService userService;

    @GetMapping("/count")
    public int countUsers() {
        return userService.countUsers();
    }

    @PostMapping("/signup")
    public ResponseEntity<AuthResponseDTO> signup(@RequestBody @Valid UserDataDTO user) {
        return ResponseEntity.status(201).body(userService.signup(user.username(), user.email(), user.password()));
    }

    @PostMapping("/login")
    public AuthResponseDTO login(@RequestBody @Valid UserLoginDataDTO user) {
        return userService.login(user.email(), user.password());
    }

    @PostMapping("/refresh")
    public AuthResponseDTO refresh(@RequestBody @Valid RefreshTokenRequestDTO refreshToken) {
        return userService.refresh(refreshToken.refreshToken());
    }

//    TEMP FOR DEV TODO: remove
    @GetMapping("/id")
    public String getId(@RequestParam String token) {
        return userService.getId(token);
    }
}
