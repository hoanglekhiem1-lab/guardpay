# GuardPay — Purchase Approval & Real-Time Security Notification Web App

GuardPay is a full-stack purchase approval and account-protection web application that connects external websites via signed webhooks, pushes instant approval alerts to the user, cryptographically signs approval/rejection decisions, and sends signed callbacks back to update the merchant website's order status.

## High-Level Architecture

```text
Merchant Website (or /simulator.html)
  │
  │ POST /api/webhooks/events (HMAC-SHA256 signed)
  ▼
GuardPay Backend API (C# .NET HTTP + SSE + Crypto Engine)
  │
  │ Server-Sent Events (/api/events/stream) + Browser Push Notification
  ▼
GuardPay Web App (/)
  │
  │ User taps [Approve] or [Reject] (+ 2FA / Biometric Step-Up for high risk)
  ▼
GuardPay Backend API
  │  • Records HMAC-SHA256 signed, SHA-256 hash-chained entry in ApprovalLogs
  │  • Sends signed HTTP POST callback to connected website's Callback URL
  ▼
Merchant Website (/api/merchant-sim/callback)
  └─ Completes or cancels the order in real time
```

## Supported Event Types

- `purchase_pending` — User approval required before completing a purchase
- `large_transaction` — Automatically triggered above configurable USD threshold (enforces 2FA / Biometric step-up)
- `card_added` — New payment card added (automatically tracked in `Cards`, approve or freeze immediately)
- `subscription_started` — New recurring subscription authorization
- `new_device_login` — Login from an unrecognized device / location
- `account_change` — Sensitive account security modifications

## Security Features Implemented

- **Salted PBKDF2-HMAC-SHA256** password hashing (15,000 iterations)
- **HS256 JWT Authentication** with expiration validation
- **RFC 6238 TOTP Two-Factor Authentication (2FA)** (Base32 secrets + live 30s 6-digit verification)
- **Biometric / Step-Up Approval** enforcement on high-risk & large transactions
- **HMAC-SHA256 Webhook & Transaction Signing** (`X-GuardPay-Signature`)
- **Tamper-Evident Hash-Chained Audit Logs (`ApprovalLogs`)** with one-click SHA-256 chain integrity verification

## Quick Start (Zero External Dependencies on Windows)

```powershell
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

Then open:
- **GuardPay Web App:** http://localhost:8080/
- **Standalone Merchant Website Simulator:** http://localhost:8080/simulator.html

Pre-seeded Demo Account:
- **Email:** `demo@guardpay.app`
- **Password:** `GuardPay2026!`
- **User ID:** `12345`

## Example API Flow

### 1. Website → GuardPay Backend (`POST /api/webhooks/events`)
```json
{
  "event": "purchase_pending",
  "userId": "12345",
  "amount": 99.99,
  "merchant": "Amazon"
}
```

### 2. User Decision → GuardPay Backend (`POST /api/approvals`)
```json
{
  "purchaseId": "pur_abc123",
  "action": "approve"
}
```

### 3. Database Schema
See `database/schema.sql` for the production PostgreSQL/MySQL DDL (`users`, `connected_sites`, `cards`, `purchases`, `approval_logs`). Runtime persistence is stored automatically in `data/guardpay-db.json`.
