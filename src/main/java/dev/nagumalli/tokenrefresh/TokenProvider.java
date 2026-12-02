package dev.nagumalli.tokenrefresh;

import dev.nagumalli.tokenrefresh.Credential.Status;
import dev.nagumalli.tokenrefresh.OAuthClient.InvalidGrantException;
import dev.nagumalli.tokenrefresh.OAuthClient.OAuthUnavailableException;
import dev.nagumalli.tokenrefresh.TokenRefreshException.ReauthRequired;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Hands out access tokens and guarantees at most one refresh per connection at a time,
 * across every thread and every instance.
 *
 * <p>Two layers, because they solve different problems:
 * <ol>
 *   <li><b>In-process single flight</b> ({@link #inFlight}): 50 threads in one JVM that all see an
 *       expired token share one future. Only one of them touches the database lease.</li>
 *   <li><b>Database lease + fencing token</b> ({@link TokenStore}): across instances, exactly one
 *       holder calls the token endpoint. The lease expires, so a crashed holder blocks others for at
 *       most {@code leaseDuration}. The fence makes sure a holder that stalled past its lease can't
 *       overwrite newer tokens.</li>
 * </ol>
 *
 * <p>Refreshing twice is not just wasteful. Providers that rotate refresh tokens treat the second
 * use of the same refresh token as replay and revoke it, which disconnects the customer.
 */
@Service
public class TokenProvider {

    private static final Logger log = LoggerFactory.getLogger(TokenProvider.class);
    private static final Duration MIN_BACKOFF = Duration.ofMillis(25);
    private static final Duration MAX_BACKOFF = Duration.ofMillis(400);

    private final TokenStore store;
    private final OAuthClient oauth;
    private final RefreshSettings settings;
    private final Clock clock;
    private final String instanceId;
    private final ConcurrentHashMap<String, CompletableFuture<String>> inFlight = new ConcurrentHashMap<>();

    @Autowired
    public TokenProvider(TokenStore store, OAuthClient oauth, RefreshSettings settings, Clock clock) {
        this(store, oauth, settings, clock, "instance-" + UUID.randomUUID());
    }

    TokenProvider(TokenStore store, OAuthClient oauth, RefreshSettings settings, Clock clock, String instanceId) {
        this.store = store;
        this.oauth = oauth;
        this.settings = settings;
        this.clock = clock;
        this.instanceId = instanceId;
    }

    /** A token valid for at least {@code refreshSkew}. Refreshes only if needed. */
    public String accessToken(String connectionId) {
        Credential c = load(connectionId);
        if (c.usableAt(clock.instant(), settings.refreshSkew())) {
            return c.accessToken();
        }
        return singleFlight(connectionId, null);
    }

    /**
     * Called after the API rejected {@code rejectedToken} with 401 (revoked early, clock skew).
     * If another caller already replaced that token, return the new one rather than refreshing again.
     * Without this check, a burst of 401s turns into a burst of refreshes.
     */
    public String refreshAfterUnauthorized(String connectionId, String rejectedToken) {
        Credential c = load(connectionId);
        if (!rejectedToken.equals(c.accessToken()) && c.usableAt(clock.instant(), settings.refreshSkew())) {
            return c.accessToken();
        }
        return singleFlight(connectionId, rejectedToken);
    }

    private String singleFlight(String connectionId, String rejectedToken) {
        CompletableFuture<String> mine = new CompletableFuture<>();
        CompletableFuture<String> leader = inFlight.putIfAbsent(connectionId, mine);
        if (leader != null) {
            return await(connectionId, leader);
        }
        try {
            String token = refreshAcrossInstances(connectionId, rejectedToken);
            mine.complete(token);
            return token;
        } catch (RuntimeException e) {
            mine.completeExceptionally(e);
            throw e;
        } finally {
            inFlight.remove(connectionId, mine);
        }
    }

    private String refreshAcrossInstances(String connectionId, String rejectedToken) {
        Instant deadline = clock.instant().plus(settings.waitTimeout());
        Duration backoff = MIN_BACKOFF;

        while (true) {
            // Re-check first: whoever held the lease before us may have just finished.
            Credential c = load(connectionId);
            if (isFresh(c, rejectedToken)) {
                return c.accessToken();
            }

            Instant now = clock.instant();
            OptionalLong fence = store.tryAcquireLease(connectionId, instanceId, now, now.plus(settings.leaseDuration()));
            if (fence.isPresent()) {
                String token = refreshHoldingLease(connectionId, rejectedToken, fence.getAsLong());
                if (token != null) {
                    return token;
                }
                continue; // fenced out: someone newer refreshed, so loop and read their token
            }

            if (now.isAfter(deadline)) {
                throw new TokenRefreshException(connectionId + ": timed out waiting for another instance to refresh");
            }
            sleep(backoff);
            backoff = backoff.multipliedBy(2).compareTo(MAX_BACKOFF) > 0 ? MAX_BACKOFF : backoff.multipliedBy(2);
        }
    }

    /** @return the new access token, or null if our lease was taken over while we worked */
    private String refreshHoldingLease(String connectionId, String rejectedToken, long fence) {
        // Between our last read and getting the lease, the previous holder may have saved.
        Credential c = load(connectionId);
        if (isFresh(c, rejectedToken)) {
            store.releaseLease(connectionId, fence, null, clock.instant());
            return c.accessToken();
        }

        TokenResponse tokens;
        try {
            tokens = oauth.refresh(c.refreshToken());
        } catch (InvalidGrantException e) {
            // Retrying a dead refresh token only adds load and noise. Park the connection and say so.
            store.markNeedsReauth(connectionId, fence, e.getMessage(), clock.instant());
            log.warn("connection {} needs re-authorisation: {}", connectionId, e.getMessage());
            throw new ReauthRequired(connectionId, e.getMessage());
        } catch (OAuthUnavailableException e) {
            store.releaseLease(connectionId, fence, e.getMessage(), clock.instant());
            throw new TokenRefreshException(connectionId + ": token endpoint unavailable", e);
        } catch (RuntimeException e) {
            store.releaseLease(connectionId, fence, e.toString(), clock.instant());
            throw e;
        }

        if (!store.saveRefreshed(connectionId, fence, tokens, clock.instant())) {
            log.warn("connection {}: lease (fence {}) was taken over during refresh; discarding our result",
                    connectionId, fence);
            return null;
        }
        return tokens.accessToken();
    }

    private boolean isFresh(Credential c, String rejectedToken) {
        boolean replaced = rejectedToken == null || !rejectedToken.equals(c.accessToken());
        return replaced && c.usableAt(clock.instant(), settings.refreshSkew());
    }

    private Credential load(String connectionId) {
        Credential c = store.find(connectionId)
                .orElseThrow(() -> new TokenRefreshException("unknown connection " + connectionId));
        if (c.status() == Status.NEEDS_REAUTH) {
            throw new ReauthRequired(connectionId, c.lastError());
        }
        return c;
    }

    private String await(String connectionId, CompletableFuture<String> leader) {
        try {
            return leader.get(settings.waitTimeout().toMillis(), TimeUnit.MILLISECONDS);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof RuntimeException re) {
                throw re;
            }
            throw new TokenRefreshException(connectionId + ": refresh failed", e.getCause());
        } catch (TimeoutException e) {
            throw new TokenRefreshException(connectionId + ": timed out waiting for in-flight refresh", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new TokenRefreshException(connectionId + ": interrupted", e);
        }
    }

    private static void sleep(Duration d) {
        try {
            Thread.sleep(d);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new TokenRefreshException("interrupted while waiting for refresh", e);
        }
    }
}
