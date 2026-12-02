package dev.nagumalli.tokenrefresh;

import dev.nagumalli.tokenrefresh.Credential.Status;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.OptionalLong;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

/**
 * The database row is both the token cache and the distributed lock. No Redis, no ZooKeeper:
 * the lock lives next to the data it protects and inherits its durability.
 */
@Repository
public class TokenStore {

    private final JdbcClient jdbc;

    public TokenStore(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<Credential> find(String connectionId) {
        return jdbc.sql("SELECT * FROM oauth_credential WHERE connection_id = ?").param(connectionId)
                .query(TokenStore::map).optional();
    }

    /** Called by the OAuth connect callback when a user (re)authorises a connection. */
    @Transactional
    public void connect(String connectionId, String accessToken, String refreshToken, Instant expiresAt, Instant now) {
        int updated = jdbc.sql("""
                        UPDATE oauth_credential SET access_token = ?, refresh_token = ?, expires_at = ?, status = 'ACTIVE',
                               last_error = NULL, lease_owner = NULL, lease_until = NULL, fence = fence + 1, updated_at = ?
                        WHERE connection_id = ?""")
                .params(accessToken, refreshToken, ts(expiresAt), ts(now), connectionId).update();
        if (updated == 0) {
            jdbc.sql("""
                            INSERT INTO oauth_credential (connection_id, access_token, refresh_token, expires_at, updated_at)
                            VALUES (?, ?, ?, ?, ?)""")
                    .params(connectionId, accessToken, refreshToken, ts(expiresAt), ts(now)).update();
        }
    }

    /**
     * Grants the refresh lease if nobody holds it or the holder's lease has expired. Expiry is
     * what makes a crashed or OOM-killed holder harmless: nobody has to clear a stuck flag by hand.
     *
     * @return the new fencing token, or empty if someone else holds a live lease
     */
    @Transactional
    public OptionalLong tryAcquireLease(String connectionId, String owner, Instant now, Instant leaseUntil) {
        int granted = jdbc.sql("""
                        UPDATE oauth_credential SET lease_owner = ?, lease_until = ?, fence = fence + 1
                        WHERE connection_id = ? AND status = 'ACTIVE' AND (lease_until IS NULL OR lease_until <= ?)""")
                .params(owner, ts(leaseUntil), connectionId, ts(now)).update();
        if (granted == 0) {
            return OptionalLong.empty();
        }
        // Still inside the transaction that holds the row lock, so this reads our own fence.
        return OptionalLong.of(jdbc.sql("SELECT fence FROM oauth_credential WHERE connection_id = ?")
                .param(connectionId).query(Long.class).single());
    }

    /**
     * Stores the refreshed tokens only if {@code fence} is still current. A holder that stalled past its
     * lease (GC pause, network partition) must not overwrite the newer holder's tokens: with rotating
     * refresh tokens that would save a refresh token the provider has already invalidated.
     *
     * @return false if the lease was taken over and the write was discarded
     */
    @Transactional
    public boolean saveRefreshed(String connectionId, long fence, TokenResponse tokens, Instant now) {
        return jdbc.sql("""
                        UPDATE oauth_credential
                        SET access_token = ?, refresh_token = COALESCE(?, refresh_token), expires_at = ?,
                            last_error = NULL, lease_owner = NULL, lease_until = NULL, updated_at = ?
                        WHERE connection_id = ? AND fence = ?""")
                .params(tokens.accessToken(), tokens.refreshToken(), ts(now.plus(tokens.expiresIn())), ts(now),
                        connectionId, fence)
                .update() == 1;
    }

    @Transactional
    public void releaseLease(String connectionId, long fence, String error, Instant now) {
        jdbc.sql("""
                        UPDATE oauth_credential SET lease_owner = NULL, lease_until = NULL, last_error = ?, updated_at = ?
                        WHERE connection_id = ? AND fence = ?""")
                .params(error, ts(now), connectionId, fence).update();
    }

    @Transactional
    public void markNeedsReauth(String connectionId, long fence, String error, Instant now) {
        jdbc.sql("""
                        UPDATE oauth_credential SET status = 'NEEDS_REAUTH', last_error = ?, lease_owner = NULL,
                               lease_until = NULL, updated_at = ?
                        WHERE connection_id = ? AND fence = ?""")
                .params(error, ts(now), connectionId, fence).update();
    }

    private static Credential map(ResultSet rs, int n) throws SQLException {
        return new Credential(rs.getString("connection_id"), rs.getString("access_token"),
                rs.getString("refresh_token"), instant(rs, "expires_at"), Status.valueOf(rs.getString("status")),
                rs.getString("last_error"), rs.getString("lease_owner"), instant(rs, "lease_until"),
                rs.getLong("fence"));
    }

    private static Instant instant(ResultSet rs, String col) throws SQLException {
        OffsetDateTime t = rs.getObject(col, OffsetDateTime.class);
        return t == null ? null : t.toInstant();
    }

    private static OffsetDateTime ts(Instant i) {
        return i == null ? null : OffsetDateTime.ofInstant(i, ZoneOffset.UTC);
    }
}
