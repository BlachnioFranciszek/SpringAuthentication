package com.fliks.fliks.Controllers;

import com.fliks.fliks.DTO.AuthResponseDTO;
import com.fliks.fliks.DTO.UserDataDTO;
import com.fliks.fliks.DTO.UserLoginDataDTO;
import com.fliks.fliks.Services.UserService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
public class UserControler {

    private final UserService userService;

    @GetMapping("/count")
    public int countUsers() {
        return userService.countUsers();
    }

    @PostMapping("/signup")
    public AuthResponseDTO signup(@RequestBody @Valid UserDataDTO user) {
        return userService.signup(user.username(), user.email(), user.password());
    }

    @PostMapping("/login")
    public AuthResponseDTO login(@RequestBody @Valid UserLoginDataDTO user) {
        return userService.login(user.email(), user.password());
    }

//    TEMP FOR DEV TODO: remove
    @GetMapping("/id")
    public String getId(@RequestParam String token) {
        return userService.getId(token);
    }
}
