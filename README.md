# single-flight-token-refresh

Exactly-once OAuth token refresh across threads and service instances, in Java 21 and Spring Boot.

When an access token expires, every thread on every pod finds out at the same moment. If each one
refreshes, you get a refresh storm. With providers that **rotate refresh tokens**, the second use of
the same refresh token counts as replay: the provider revokes the grant and the customer's
integration silently disconnects. This library makes sure exactly one caller refreshes and the
rest wait for its result.

```
 60 callers on 3 pods, token expired
        │
        ▼
 ┌─ per-JVM single flight ───────────────┐   threads in one pod share one CompletableFuture
 │  pod-a: 1 leader, 19 waiters          │
 │  pod-b: 1 leader, 19 waiters          │
 │  pod-c: 1 leader, 19 waiters          │
 └───────────────┬───────────────────────┘
                 ▼
 ┌─ DB lease on the credential row ──────┐   UPDATE … WHERE lease_until <= now   (fence = fence+1)
 │  pod-b wins → calls token endpoint    │   others poll with backoff, re-reading the row
 │  save … WHERE fence = :myFence        │   stale holder's write is rejected
 └───────────────────────────────────────┘
        │
        ▼
 1 call to the token endpoint, 60 callers get at-1
```

## Run it

```bash
./mvnw verify    # 14 tests, no Docker needed (H2 in PostgreSQL mode)
```

The test provider (`RotatingOAuthServer`) behaves like a strict real one. It rotates the refresh
token on every call and rejects reuse with `invalid_grant`, so any double refresh fails the test.

## Why it is designed this way

**1. Two layers, because they solve different problems.** An in-process `ConcurrentHashMap` of
futures collapses one pod's threads into one caller, so the database sees one lease attempt per pod,
not per thread. The database lease then picks one pod. Either layer alone is not enough.

**2. The lock lives in the row it protects.** No Redis or ZooKeeper. The lease is two columns on
`oauth_credential`, taken with a conditional `UPDATE`. One less system to run, and the lock is as
durable and consistent as the tokens.

**3. Leases expire, so crashes heal themselves.** A boolean "refresh in progress" flag held by a pod
that gets OOM-killed stays set forever. Every caller then waits on a refresh that will never finish,
until someone clears it by hand. A lease with `lease_until` lets the next caller take over after
`lease-duration` (see `crashedLeaseHolderIsTakenOverOnceItsLeaseExpires`).

**4. Fencing tokens stop the zombie write.** Expiring leases create a new risk: a holder that stalls
(GC pause, slow network) past its lease, then wakes up and saves. With rotating refresh tokens it
would overwrite the newer holder's refresh token with one the provider has already invalidated. Every
lease grant bumps `fence`, and `saveRefreshed` only writes `WHERE fence = :mine`.

**5. Lease duration > HTTP timeout.** `lease-duration` (15s) is longer than connect + read timeout
(13s), so a holder that is still alive can't lose its lease mid-call. Fencing covers the cases that
still slip through.

**6. Permanent and transient failures are handled differently.** `invalid_grant` means the grant is
gone and only a human can fix it. The connection is parked as `NEEDS_REAUTH`, callers fail fast with
`ReauthRequired`, and the provider is not called again until the user reconnects. Timeouts, 5xx and
429 release the lease and surface an error. The next call retries.

**7. A burst of 401s is one refresh, not N.** `refreshAfterUnauthorized(conn, rejectedToken)` only
refreshes if the stored token is still the one that was rejected. If another caller has already
replaced it, you get the new one. `BearerTokenInterceptor` retries once and returns the second 401
to the caller instead of looping.

**8. Refresh early.** Tokens are refreshed `refresh-skew` (60s) before expiry, so a request never
starts with a token that dies in flight.

**9. One row per connection.** Keeping every tenant's tokens in one shared blob (one secret, one
document) makes a refresh storm on one connection a failure for all of them: lock contention, or
running out of a per-secret version quota. Per-connection rows keep the blast radius to one customer.

## Layout

| Path | What |
|---|---|
| `TokenProvider.java` | `accessToken`, `refreshAfterUnauthorized`: single flight + lease loop |
| `TokenStore.java` | credential row: lease acquire, fenced save, release, park |
| `HttpOAuthClient.java` | RFC 6749 refresh_token grant, `invalid_grant` vs retryable errors |
| `BearerTokenInterceptor.java` | adds `Authorization`, one refresh + one retry on 401 |
| `db/migration/V1__oauth_credential.sql` | schema |

## Not built here (on purpose)

- **Encryption at rest.** Token columns would be envelope-encrypted with a KMS key in production.
- **Proactive refresh.** A scheduler could refresh tokens shortly before expiry so no user request
  ever waits. The same lease makes that safe to run on every pod.
- **Metrics.** Refresh count, wait time and `NEEDS_REAUTH` connections are the three to alert on.
  The last one is the signal that a customer is quietly disconnected.
