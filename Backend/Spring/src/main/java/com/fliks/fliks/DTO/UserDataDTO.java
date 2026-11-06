package com.fliks.fliks.DTO;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record UserDataDTO (
    @NotBlank(message = "The username can't be empty")
    String username,
    @NotBlank(message = "The email can't be empty")
    @Email(message = "The email needs to be valid")
    String email,
    @NotBlank(message = "The password can't be empty")
    @Size(min = 8, message = "Minimum password length is 8 characters")
    String password
) {}
