package dev.nagumalli.tokenrefresh;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.nagumalli.tokenrefresh.TokenRefreshException.ReauthRequired;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;

@SpringBootTest
class TokenProviderTest {

    @TestConfiguration
    static class Config {
        @Bean
        OAuthClient unusedDefaultClient() {
            return refreshToken -> {
                throw new AssertionError("tests build their own providers");
            };
        }
    }

    static final RefreshSettings SETTINGS =
            new RefreshSettings(Duration.ofMillis(600), Duration.ofSeconds(60), Duration.ofSeconds(10));

    @Autowired TokenStore store;
    final Clock clock = Clock.systemUTC();
    final ExecutorService pool = Executors.newFixedThreadPool(64);
    String connection;
    RotatingOAuthServer provider;

    @BeforeEach
    void expiredConnection() {
        connection = "carrier-" + UUID.randomUUID();
        provider = new RotatingOAuthServer("rt-0", Duration.ofMillis(150));
        store.connect(connection, "at-0", "rt-0", Instant.now().minusSeconds(1), Instant.now());
    }

    @AfterEach
    void shutdown() {
        pool.shutdownNow();
    }

    private TokenProvider instance(String name) {
        return new TokenProvider(store, provider, SETTINGS, clock, name);
    }

    private List<Object> race(int callers, java.util.function.IntFunction<java.util.concurrent.Callable<Object>> task)
            throws Exception {
        CountDownLatch go = new CountDownLatch(1);
        List<Future<Object>> futures = new ArrayList<>();
        for (int i = 0; i < callers; i++) {
            var call = task.apply(i);
            futures.add(pool.submit(() -> {
                go.await();
                try {
                    return call.call();
                } catch (RuntimeException e) {
                    return e;
                }
            }));
        }
        go.countDown();
        List<Object> out = new ArrayList<>();
        for (var f : futures) {
            out.add(f.get());
        }
        return out;
    }

    @Test
    void validTokenIsServedFromTheStoreWithoutCallingTheProvider() {
        store.connect(connection, "at-live", "rt-0", Instant.now().plus(Duration.ofHours(1)), Instant.now());

        assertThat(instance("a").accessToken(connection)).isEqualTo("at-live");
        assertThat(provider.calls).hasValue(0);
    }

    @Test
    void tokenInsideTheSkewWindowIsRefreshedBeforeItExpires() {
        store.connect(connection, "at-0", "rt-0", Instant.now().plusSeconds(30), Instant.now());

        assertThat(instance("a").accessToken(connection)).isEqualTo("at-1");
        assertThat(store.find(connection).orElseThrow().refreshToken()).isEqualTo("rt-1");
    }

    @Test
    void sixtyCallersOnThreeInstancesCauseExactlyOneRefresh() throws Exception {
        List<TokenProvider> instances = List.of(instance("pod-a"), instance("pod-b"), instance("pod-c"));

        List<Object> tokens = race(60, i -> () -> instances.get(i % 3).accessToken(connection));

        assertThat(tokens).containsOnly("at-1");
        assertThat(provider.calls).hasValue(1);
    }

    @Test
    void crashedLeaseHolderIsTakenOverOnceItsLeaseExpires() {
        Instant now = Instant.now();
        store.tryAcquireLease(connection, "pod-that-got-oom-killed", now, now.plus(SETTINGS.leaseDuration()));

        long started = System.nanoTime();
        assertThat(instance("survivor").accessToken(connection)).isEqualTo("at-1");

        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(3));
        assertThat(provider.calls).hasValue(1);
        assertThat(store.find(connection).orElseThrow().leaseOwner()).isNull();
    }

    @Test
    void holderThatStalledPastItsLeaseCannotOverwriteNewerTokens() {
        Instant now = Instant.now();
        long staleFence = store.tryAcquireLease(connection, "slow-pod", now.minusSeconds(10), now.minusSeconds(5))
                .orElseThrow();

        assertThat(instance("fast-pod").accessToken(connection)).isEqualTo("at-1");

        boolean saved = store.saveRefreshed(connection, staleFence,
                new TokenResponse("at-stale", "rt-stale", Duration.ofHours(1)), Instant.now());
        assertThat(saved).isFalse();
        assertThat(store.find(connection).orElseThrow().refreshToken()).isEqualTo("rt-1");
    }

    @Test
    void invalidGrantParksTheConnectionInsteadOfRetrying() {
        store.connect(connection, "at-0", "rt-revoked", Instant.now().minusSeconds(1), Instant.now());
        TokenProvider tokens = instance("a");

        assertThatThrownBy(() -> tokens.accessToken(connection)).isInstanceOf(ReauthRequired.class);
        assertThatThrownBy(() -> tokens.accessToken(connection)).isInstanceOf(ReauthRequired.class);

        assertThat(provider.calls).hasValue(1);
        assertThat(store.find(connection).orElseThrow().status()).isEqualTo(Credential.Status.NEEDS_REAUTH);
    }

    @Test
    void reconnectingClearsTheReauthState() {
        store.connect(connection, "at-0", "rt-revoked", Instant.now().minusSeconds(1), Instant.now());
        TokenProvider tokens = instance("a");
        assertThatThrownBy(() -> tokens.accessToken(connection)).isInstanceOf(ReauthRequired.class);

        store.connect(connection, "at-new", "rt-0", Instant.now().plus(Duration.ofHours(1)), Instant.now());

        assertThat(tokens.accessToken(connection)).isEqualTo("at-new");
    }

    @Test
    void transientProviderFailureReleasesTheLeaseSoTheNextCallCanRetry() {
        TokenProvider tokens = instance("a");
        provider.unavailable = true;
        assertThatThrownBy(() -> tokens.accessToken(connection)).isInstanceOf(TokenRefreshException.class)
                .isNotInstanceOf(ReauthRequired.class);
        assertThat(store.find(connection).orElseThrow().leaseOwner()).isNull();

        provider.unavailable = false;
        assertThat(tokens.accessToken(connection)).isEqualTo("at-1");
    }

    @Test
    void burstOf401sForTheSameTokenCausesOneRefresh() throws Exception {
        store.connect(connection, "at-0", "rt-0", Instant.now().plus(Duration.ofHours(1)), Instant.now());
        List<TokenProvider> instances = List.of(instance("pod-a"), instance("pod-b"));

        List<Object> tokens = race(40, i -> () -> instances.get(i % 2).refreshAfterUnauthorized(connection, "at-0"));

        assertThat(tokens).containsOnly("at-1");
        assertThat(provider.calls).hasValue(1);
    }
}
