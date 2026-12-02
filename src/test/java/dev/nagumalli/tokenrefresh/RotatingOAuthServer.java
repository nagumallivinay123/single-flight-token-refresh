package dev.nagumalli.tokenrefresh;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Behaves like a strict real provider: every refresh rotates the refresh token, and presenting
 * an already-used refresh token is treated as replay (invalid_grant). Any double refresh fails loudly.
 */
class RotatingOAuthServer implements OAuthClient {

    final AtomicInteger calls = new AtomicInteger();
    private final Duration latency;
    private String currentRefreshToken;
    private int generation;
    volatile boolean unavailable;

    RotatingOAuthServer(String initialRefreshToken, Duration latency) {
        this.currentRefreshToken = initialRefreshToken;
        this.latency = latency;
    }

    @Override
    public TokenResponse refresh(String refreshToken) {
        calls.incrementAndGet();
        sleep(latency);
        if (unavailable) {
            throw new OAuthUnavailableException("503 from token endpoint", null);
        }
        synchronized (this) {
            if (!refreshToken.equals(currentRefreshToken)) {
                throw new InvalidGrantException("refresh token " + refreshToken + " was already used");
            }
            generation++;
            currentRefreshToken = "rt-" + generation;
            return new TokenResponse("at-" + generation, currentRefreshToken, Duration.ofHours(1));
        }
    }

    private static void sleep(Duration d) {
        try {
            Thread.sleep(d);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
