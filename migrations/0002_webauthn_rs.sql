-- Migrate passkeys and webauthn_challenges tables to store webauthn-rs state & Passkey structs

DROP TABLE IF EXISTS webauthn_challenges;
DROP TABLE IF EXISTS passkeys;

CREATE TABLE passkeys (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BLOB NOT NULL UNIQUE,
    name TEXT NOT NULL,
    passkey_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX idx_passkeys_user_id ON passkeys(user_id);

CREATE TABLE webauthn_challenges (
    id TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL, -- 'register', 'login', 'discoverable_login'
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    rp_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    state_json TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_webauthn_challenges_expires_at ON webauthn_challenges(expires_at);
