package dev.nagumalli.tokenrefresh;

import java.time.Duration;

/** {@code refreshToken} is null when the provider does not rotate refresh tokens. */
public record TokenResponse(String accessToken, String refreshToken, Duration expiresIn) {}
