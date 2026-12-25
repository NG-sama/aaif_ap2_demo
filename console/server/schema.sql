-- An owner is the thumbprint of a user key. There are no accounts and no passwords.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash text PRIMARY KEY,
    owner_jkt  text NOT NULL,
    expires_at bigint NOT NULL
);
CREATE TABLE IF NOT EXISTS used_challenges (
    challenge  text PRIMARY KEY,
    expires_at bigint NOT NULL
);
-- A bridge token lets a guard report held payments for one owner. It cannot decide.
CREATE TABLE IF NOT EXISTS bridges (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_jkt  text NOT NULL,
    token_hash text NOT NULL UNIQUE,
    label      text NOT NULL,
    created_at bigint NOT NULL,
    seen_at    bigint
);
CREATE TABLE IF NOT EXISTS requests (
    owner_jkt    text NOT NULL,
    approval_id  text NOT NULL,
    status       text NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'paid')),
    cart_id      text NOT NULL,
    items_hash   text NOT NULL,
    amount_minor bigint NOT NULL CHECK (amount_minor > 0),
    currency     text NOT NULL,
    payee_id     text NOT NULL,
    agent_jkt    text NOT NULL,
    mandate_id   text NOT NULL,
    payee_name   text NOT NULL,
    items_json   text NOT NULL, -- the exact text that hashes to items_hash
    reasons      jsonb NOT NULL,
    expires_at   bigint NOT NULL,
    received_at  bigint NOT NULL,
    sample       boolean NOT NULL DEFAULT false,
    PRIMARY KEY (owner_jkt, approval_id)
);
CREATE INDEX IF NOT EXISTS requests_open ON requests (owner_jkt, status, expires_at);
-- Only ever inserted into. Taking back an approval adds a second row.
CREATE TABLE IF NOT EXISTS decisions (
    seq         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_jkt   text NOT NULL,
    approval_id text NOT NULL,
    verdict     text NOT NULL CHECK (verdict IN ('approve', 'deny')),
    statement   text NOT NULL,
    decided_at  bigint NOT NULL,
    UNIQUE (owner_jkt, approval_id, verdict),
    FOREIGN KEY (owner_jkt, approval_id) REFERENCES requests ON DELETE CASCADE
);
