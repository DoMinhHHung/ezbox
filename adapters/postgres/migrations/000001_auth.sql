CREATE TABLE beebox_auth_identities (
    identity_ref uuid PRIMARY KEY,
    fields jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE beebox_auth_identity_unique_values (
    provider_domain text NOT NULL,
    identity_ref uuid NOT NULL REFERENCES beebox_auth_identities(identity_ref) ON DELETE CASCADE,
    field_name text NOT NULL,
    value_type text NOT NULL CHECK (value_type IN ('string', 'boolean', 'integer')),
    value_text text NOT NULL,
    lock_key_high integer NOT NULL,
    lock_key_low integer NOT NULL
);

CREATE INDEX beebox_auth_identity_unique_lock_idx
    ON beebox_auth_identity_unique_values(provider_domain, lock_key_high, lock_key_low);

CREATE INDEX beebox_auth_identity_unique_identity_idx
    ON beebox_auth_identity_unique_values(identity_ref);

CREATE TABLE beebox_auth_credentials (
    identity_ref uuid NOT NULL REFERENCES beebox_auth_identities(identity_ref) ON DELETE CASCADE,
    field_name text NOT NULL,
    algorithm text NOT NULL,
    encoded text NOT NULL,
    PRIMARY KEY (identity_ref, field_name)
);

CREATE TABLE beebox_auth_verification_challenges (
    provider_domain text NOT NULL,
    function_name text NOT NULL,
    challenge_id text NOT NULL,
    identity_ref uuid NOT NULL REFERENCES beebox_auth_identities(identity_ref) ON DELETE CASCADE,
    target_field text NOT NULL,
    target_value text NOT NULL,
    verifier bytea NOT NULL CHECK (octet_length(verifier) > 0),
    created_at timestamptz NOT NULL,
    ttl_seconds text NOT NULL CHECK (ttl_seconds ~ '^[1-9][0-9]*$'),
    max_attempts text NOT NULL CHECK (max_attempts ~ '^[1-9][0-9]*$'),
    failed_attempts text NOT NULL CHECK (failed_attempts ~ '^[0-9]+$'),
    consumed_at timestamptz,
    PRIMARY KEY (provider_domain, function_name, challenge_id)
);

CREATE TABLE beebox_auth_verification_completions (
    provider_domain text NOT NULL,
    function_name text NOT NULL,
    challenge_id text NOT NULL,
    identity_ref uuid NOT NULL REFERENCES beebox_auth_identities(identity_ref) ON DELETE CASCADE,
    target_field text NOT NULL,
    target_value text NOT NULL,
    completed_at timestamptz NOT NULL,
    PRIMARY KEY (provider_domain, function_name, challenge_id),
    FOREIGN KEY (provider_domain, function_name, challenge_id)
        REFERENCES beebox_auth_verification_challenges(provider_domain, function_name, challenge_id)
        ON DELETE CASCADE
);
