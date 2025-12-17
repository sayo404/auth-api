package com.sayoridev.auth_api.service;

import com.sayoridev.auth_api.dto.*;
import com.sayoridev.auth_api.entity.RefreshToken;
import com.sayoridev.auth_api.entity.User;
import com.sayoridev.auth_api.repository.UserRepository;
import com.sayoridev.auth_api.repository.RefreshTokenRepository;
import com.sayoridev.auth_api.security.TokenHasher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.sayoridev.auth_api.security.JwtService;
import org.springframework.security.crypto.password.PasswordEncoder;


@Service
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RefreshTokenRepository refreshTokenRepository;
    private final long refreshDays;

    public UserService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       JwtService jwtService,
                       RefreshTokenRepository refreshTokenRepository,
                       @org.springframework.beans.factory.annotation.Value("${app.jwt.refresh-days}") long refreshDays) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTokenRepository = refreshTokenRepository;
        this.refreshDays = refreshDays;
    }

    public UserResponse register(RegisterRequest req) {
        String email = req.email().trim().toLowerCase();

        if (userRepository.existsByEmail(email)) {
            throw new IllegalArgumentException("Email ya registrado");
        }

        User user = User.builder()
                .email(email)
                .passwordHash(passwordEncoder.encode(req.password()))
                .role("USER")
                .enabled(true)
                .build();

        User saved = userRepository.save(user);

        return new UserResponse(saved.getId(), saved.getEmail(), saved.getRole());
    }

    public AuthResponse login(LoginRequest req) {
        String email = req.email().trim().toLowerCase();

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("Credenciales inválidas"));

        if (!user.isEnabled()) {
            throw new IllegalArgumentException("Usuario deshabilitado");
        }

        if (!passwordEncoder.matches(req.password(), user.getPasswordHash())) {
            throw new IllegalArgumentException("Credenciales inválidas");
        }

        String access = jwtService.createAccessToken(user.getId(), user.getEmail(), user.getRole());
        String refresh = createAndStoreRefreshToken(user);
        return new AuthResponse(access, "Bearer", refresh);
    }

    private String createAndStoreRefreshToken(User user) {
        String rawRefresh = java.util.UUID.randomUUID().toString(); // lo que regresas al cliente
        String hash = TokenHasher.sha256(rawRefresh);               // lo que guardas en BD

        RefreshToken rt = RefreshToken.builder()
                .user(user)
                .tokenHash(hash)
                .expiresAt(java.time.Instant.now().plusSeconds(refreshDays * 24 * 60 * 60))
                .revoked(false)
                .build();

        refreshTokenRepository.save(rt);
        return rawRefresh;
    }

    public AuthResponse refresh(RefreshRequest req) {
        String hash = TokenHasher.sha256(req.refreshToken());

        RefreshToken stored = refreshTokenRepository.findByTokenHash(hash)
                .orElseThrow(() -> new IllegalArgumentException("Refresh token inválido"));

        if (stored.isRevoked()) {
            throw new IllegalArgumentException("Refresh token revocado");
        }

        if (stored.getExpiresAt().isBefore(java.time.Instant.now())) {
            throw new IllegalArgumentException("Refresh token expirado");
        }

        // Rotación: revocar el viejo
        stored.setRevoked(true);
        refreshTokenRepository.save(stored);

        User user = stored.getUser();

        // Nuevo access + nuevo refresh
        String newAccess = jwtService.createAccessToken(user.getId(), user.getEmail(), user.getRole());
        String newRefresh = createAndStoreRefreshToken(user);

        return new AuthResponse(newAccess, "Bearer", newRefresh);
    }

    public void logout(LogoutRequest req) {
        String hash = TokenHasher.sha256(req.refreshToken());

        refreshTokenRepository.findByTokenHash(hash).ifPresent(rt -> {
            rt.setRevoked(true);
            refreshTokenRepository.save(rt);
        });
    }
}
