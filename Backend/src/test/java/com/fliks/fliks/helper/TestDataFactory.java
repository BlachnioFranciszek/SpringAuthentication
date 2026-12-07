package com.fliks.fliks.helper;


import com.fliks.fliks.DTO.UserDataDTO;
import com.fliks.fliks.DTO.UserLoginDataDTO;
import com.fliks.fliks.Entities.User;

public final class TestDataFactory {

    private final static String mainPath = "/api/users";
    public final static String loginPath = mainPath + "/login";
    public final static String signUpPath = mainPath + "/signup";
    public final static String refreshPath = mainPath + "/refresh";


    private TestDataFactory() {}

    public static UserDataDTO signupRequest() {
        return new UserDataDTO(
                "test1234",
                "test@example.com",
                "Password123!"
        );
    }

    public static UserLoginDataDTO loginRequest() {
        return new UserLoginDataDTO(
                "test@example.com",
                "Password123!"
        );
    }

    public static User user() {
        return new User("test1234", "test@example.com", "Password123!");
    }
}