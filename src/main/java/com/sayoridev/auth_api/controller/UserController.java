package com.sayoridev.auth_api.controller;

import com.sayoridev.auth_api.dto.UserResponse;
import com.sayoridev.auth_api.entity.User;
import com.sayoridev.auth_api.repository.UserRepository;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/users")
public class UserController {

    private final UserRepository userRepository;

    public UserController(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @GetMapping("/me")
    public UserResponse me(Authentication authentication) {
        // En nuestro filtro guardamos el userId en el "principal"
        Long userId = Long.valueOf(authentication.getName());

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("Usuario no encontrado"));

        return new UserResponse(user.getId(), user.getEmail(), user.getRole());
    }
}
