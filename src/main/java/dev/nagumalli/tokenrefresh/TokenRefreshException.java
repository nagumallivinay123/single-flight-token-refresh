package dev.nagumalli.tokenrefresh;

public class TokenRefreshException extends RuntimeException {

    public TokenRefreshException(String message) {
        super(message);
    }

    public TokenRefreshException(String message, Throwable cause) {
        super(message, cause);
    }

    /** Not retryable: the connection needs a user to re-authorise it. */
    public static class ReauthRequired extends TokenRefreshException {
        public ReauthRequired(String connectionId, String reason) {
            super(connectionId + " needs re-authorisation: " + reason);
        }
    }
}
