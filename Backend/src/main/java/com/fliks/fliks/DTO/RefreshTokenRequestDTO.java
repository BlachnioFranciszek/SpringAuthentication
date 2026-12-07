package com.fliks.fliks.DTO;

import jakarta.validation.constraints.NotBlank;

public record RefreshTokenRequestDTO(
        @NotBlank(message = "The refesh token can't be empty")
        String refreshToken
) {}
