-- GuardPay Purchase Approval & Security Notification Schema
-- Compatible with PostgreSQL 14+ (and easily adaptable to MySQL 8+)

CREATE TABLE IF NOT EXISTS users (
    id                  VARCHAR(64) PRIMARY KEY,
    name                VARCHAR(120) NOT NULL,
    email               VARCHAR(255) NOT NULL UNIQUE,
    password_hash       TEXT NOT NULL,              -- PBKDF2-HMAC-SHA256 salted hash
    totp_secret         VARCHAR(64),                -- Base32 RFC 6238 2FA secret
    totp_enabled        BOOLEAN NOT NULL DEFAULT FALSE,
    biometric_enabled   BOOLEAN NOT NULL DEFAULT TRUE,
    large_tx_threshold  DECIMAL(12, 2) NOT NULL DEFAULT 250.00,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS connected_sites (
    id                  VARCHAR(64) PRIMARY KEY,
    user_id             VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    site_name           VARCHAR(120) NOT NULL,
    domain              VARCHAR(255) NOT NULL,
    api_key             VARCHAR(128) NOT NULL UNIQUE,
    webhook_secret      VARCHAR(128) NOT NULL,
    callback_url        TEXT NOT NULL,
    status              VARCHAR(32) NOT NULL DEFAULT 'connected',
    connected_at        TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS cards (
    id                  VARCHAR(64) PRIMARY KEY,
    user_id             VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    brand               VARCHAR(40) NOT NULL,
    last4               CHAR(4) NOT NULL,
    exp_month           SMALLINT,
    exp_year            SMALLINT,
    nickname            VARCHAR(100),
    status              VARCHAR(32) NOT NULL DEFAULT 'active', -- active | pending_review | frozen
    added_via           VARCHAR(120),
    added_at            TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS purchases (
    id                  VARCHAR(64) PRIMARY KEY,
    user_id             VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    site_id             VARCHAR(64) REFERENCES connected_sites(id) ON DELETE SET NULL,
    order_id            VARCHAR(64),
    event_type          VARCHAR(48) NOT NULL,       -- purchase_pending | large_transaction | card_added | subscription_started | new_device_login | account_change
    merchant            VARCHAR(160) NOT NULL,
    amount              DECIMAL(12, 2) NOT NULL DEFAULT 0.00,
    currency            CHAR(3) NOT NULL DEFAULT 'USD',
    card_last4          CHAR(4),
    status              VARCHAR(32) NOT NULL DEFAULT 'pending', -- pending | approved | rejected | expired
    risk_level          VARCHAR(16) NOT NULL DEFAULT 'low',     -- low | medium | high
    requires_step_up    BOOLEAN NOT NULL DEFAULT FALSE,
    device_info         VARCHAR(255),
    location            VARCHAR(120),
    callback_url        TEXT,
    callback_status     VARCHAR(64) DEFAULT 'not_sent',
    metadata_json       TEXT,
    created_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS approval_logs (
    id                  VARCHAR(64) PRIMARY KEY,
    purchase_id         VARCHAR(64) NOT NULL REFERENCES purchases(id) ON DELETE CASCADE,
    user_id             VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action              VARCHAR(32) NOT NULL,       -- approve | reject | card_freeze | card_unfreeze
    verification_method VARCHAR(48) NOT NULL,       -- standard | biometric_passkey | totp_2fa
    signature           VARCHAR(128) NOT NULL,      -- HMAC-SHA256 transaction signature
    prev_hash           VARCHAR(64) NOT NULL,       -- Hash chain link to previous log entry
    entry_hash          VARCHAR(64) NOT NULL,       -- SHA-256 tamper-evident hash
    ip_address          VARCHAR(64),
    approved_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_purchases_user_status ON purchases(user_id, status);
CREATE INDEX IF NOT EXISTS idx_purchases_created_at  ON purchases(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cards_user            ON cards(user_id);
CREATE INDEX IF NOT EXISTS idx_approval_logs_user    ON approval_logs(user_id, approved_at DESC);
