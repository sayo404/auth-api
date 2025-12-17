package com.sayoridev.auth_api.dto;

public record UserResponse(
        Long id,
        String email,
        String role
) {}
