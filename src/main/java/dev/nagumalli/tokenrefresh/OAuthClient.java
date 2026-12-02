package dev.nagumalli.tokenrefresh;

public interface OAuthClient {

    /**
     * Exchanges a refresh token for a new access token.
     *
     * @throws InvalidGrantException     the refresh token is revoked, expired or already used;
     *                                   retrying cannot help, a human must reconnect
     * @throws OAuthUnavailableException timeouts, 5xx, 429: worth retrying later
     */
    TokenResponse refresh(String refreshToken);

    class InvalidGrantException extends RuntimeException {
        public InvalidGrantException(String message) {
            super(message);
        }
    }

    class OAuthUnavailableException extends RuntimeException {
        public OAuthUnavailableException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
