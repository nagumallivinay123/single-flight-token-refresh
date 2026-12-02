-- One row per connection, not one shared blob for every tenant: a refresh storm on one
-- connection must not be able to exhaust a resource (row lock, secret version quota) that all share.
-- In production the token columns would be encrypted at rest (envelope encryption with KMS).
CREATE TABLE oauth_credential (
    connection_id  VARCHAR(64)   PRIMARY KEY,
    access_token   VARCHAR(4096),
    refresh_token  VARCHAR(4096) NOT NULL,
    expires_at     TIMESTAMP WITH TIME ZONE,
    status         VARCHAR(16)   NOT NULL DEFAULT 'ACTIVE',
    last_error     VARCHAR(1024),
    -- Refresh lease: who may call the token endpoint right now, and until when.
    lease_owner    VARCHAR(64),
    lease_until    TIMESTAMP WITH TIME ZONE,
    -- Fencing token, bumped on every lease grant. Only the current holder's write is accepted.
    fence          BIGINT        NOT NULL DEFAULT 0,
    updated_at     TIMESTAMP WITH TIME ZONE NOT NULL
);
