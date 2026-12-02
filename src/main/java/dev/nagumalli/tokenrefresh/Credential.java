package dev.nagumalli.tokenrefresh;

import java.time.Instant;

public record Credential(String connectionId, String accessToken, String refreshToken, Instant expiresAt,
                         Status status, String lastError, String leaseOwner, Instant leaseUntil, long fence) {

    public enum Status { ACTIVE, NEEDS_REAUTH }

    boolean usableAt(Instant now, java.time.Duration skew) {
        return accessToken != null && expiresAt != null && expiresAt.minus(skew).isAfter(now);
    }
}
