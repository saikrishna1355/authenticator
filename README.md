# Synced Authenticator

A Next.js TOTP authenticator with accounts, QR scanning, sync, and password recovery.

## Setup

1. Install dependencies:

```bash
npm install
```

2. Configure environment variables:

```bash
cp .env.example .env.local
```

Update `.env.local` with a MongoDB connection string and a 32-byte base64 encryption key.
You can generate a key with:

```bash
openssl rand -base64 32
```

3. Run the dev server:

```bash
npm run dev
```

Open http://localhost:3000.

## Notes

- Email delivery is disabled. Verification and reset links are shown in the UI.
- Secrets are encrypted at rest on the server and decrypted for your session to render TOTP codes.
