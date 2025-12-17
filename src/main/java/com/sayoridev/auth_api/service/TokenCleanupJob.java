package com.sayoridev.auth_api.service;

import com.sayoridev.auth_api.repository.RefreshTokenRepository;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Instant;

@Component
public class TokenCleanupJob {

    private final RefreshTokenRepository repo;

    public TokenCleanupJob(RefreshTokenRepository repo) {
        this.repo = repo;
    }

    // cada día a las 3:00 am
    @Scheduled(cron = "0 0 3 * * *")
    public void cleanupExpired() {
        repo.deleteByExpiresAtBefore(Instant.now());
    }
}
