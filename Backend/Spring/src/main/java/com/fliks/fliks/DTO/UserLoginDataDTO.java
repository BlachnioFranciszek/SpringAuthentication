package com.fliks.fliks.DTO;

import jakarta.validation.constraints.NotBlank;

public record UserLoginDataDTO (
        @NotBlank(message = "Email can't be empty")
        String email,
        @NotBlank(message = "Password can't be empty")
        String password
)
{}
