# ✦ AuraSign — Authentication Platform

> **Universal auth for every app you ship. Hosted at aurasign.xyz.**

AuraSign is a self-hosted authentication platform with a branded dashboard, hosted auth portals per app, full REST API, JWT, 2FA support, rate limiting, and a super admin panel.

---

## 🚀 Quick Start

### 1. Install & Configure

```bash
cd aurasign/backend
npm install
cp .env.example .env
```

Edit `.env` — minimum required:

```env
JWT_SECRET=<run: node -e "console.log(require('crypto').randomBytes(64).toString('hex'))">
JWT_REFRESH_SECRET=<different 64+ char random>
SUPER_ADMIN_EMAIL=admin@aurasign.xyz
SUPER_ADMIN_PASSWORD=YourSecurePassword123!

# Brevo SMTP
SMTP_HOST=smtp-relay.brevo.com
SMTP_PORT=587
SMTP_USER=your_brevo_login@email.com
SMTP_PASS=your_brevo_smtp_key_here
EMAIL_FROM=AuraSign <noreply@aurasign.xyz>
```

### 2. Start the Server

```bash
npm run dev    # development (auto-reload)
npm start      # production
```

### 3. Open Dashboard

Visit **http://localhost:3000**

The super admin account is created automatically on first boot.

---

## 📧 Brevo (Sendinblue) SMTP Setup

1. Sign up at [brevo.com](https://brevo.com)
2. Go to **Transactional → SMTP & API**
3. Generate an SMTP key
4. Copy settings into `.env`:
   ```env
   SMTP_HOST=smtp-relay.brevo.com
   SMTP_PORT=587
   SMTP_USER=your_brevo_login@email.com
   SMTP_PASS=xsmtp_your_key_here
   EMAIL_FROM=AuraSign <noreply@aurasign.xyz>
   ```
5. In Brevo, add and verify `aurasign.xyz` as a sender domain under **Senders & IPs**

---

## 🌐 Domain Setup

See **[CLOUDFLARE_SETUP.md](./CLOUDFLARE_SETUP.md)** for full Cloudflare Tunnel configuration.

Summary:
- `aurasign.xyz` → main dashboard + API
- `auth.aurasign.xyz/auth/<slug>` → hosted auth portal for each app

---

## 🔑 Auth Portal (per-app)

Each app gets a hosted login/signup page at:

```
https://auth.aurasign.xyz/auth/<your-app-slug>
```

Features:
- Branded with your app name
- Login + Signup (if public signup enabled)
- Email verification flow
- Password reset flow
- Embeddable as iframe
- Redirects back to your app with JWT token

### Using the Portal

```html
<!-- Redirect your users to the auth portal -->
<a href="https://auth.aurasign.xyz/auth/my-app?redirect=https://myapp.com/dashboard">
  Sign In
</a>

<!-- Or embed it -->
<iframe src="https://auth.aurasign.xyz/auth/my-app" width="100%" height="600"></iframe>
```

After login, users are redirected to your `redirect` param with `?token=<jwt>` appended.

---

## 📦 Creating Your First App

1. Sign in to the dashboard at `https://aurasign.xyz`
2. Click **+ New App**
3. Fill in name, description, domain
4. Set whether to require email verification and allow public signup
5. Generate an API key: **API Keys → + Generate Key**
6. Use the key in your backend:

```bash
# Register a user
curl -X POST https://aurasign.xyz/api/v1/auth/register \
  -H "X-API-Key: as_live_your_key" \
  -H "Content-Type: application/json" \
  -d '{"email":"user@app.com","password":"Pass123","first_name":"Jane","last_name":"Doe"}'

# Login
curl -X POST https://aurasign.xyz/api/v1/auth/login \
  -H "X-API-Key: as_live_your_key" \
  -d '{"email":"user@app.com","password":"Pass123"}'

# Get current user (with user's JWT)
curl https://aurasign.xyz/api/v1/auth/me \
  -H "Authorization: Bearer <user_access_token>" \
  -H "X-API-Key: as_live_your_key"
```

---

## 🛡️ Super Admin Features

Access at `/admin` nav items (only visible when logged in as super admin):

- **Platform Overview** — total users, apps, events
- **All Apps** — suspend/unsuspend, change plan
- **All Users** — view all developer accounts
- **Plan Grants** — manually grant Pro/Enterprise to any app
- **Full Audit Log** — all auth events platform-wide

### Granting Premium Plans

1. Sign in as super admin
2. Go to **Plan Grants**
3. Click **+ Grant Plan**
4. Select the app and plan (Pro/Enterprise)
5. Add an optional internal note
6. Click **Grant Plan**

This immediately upgrades the app's plan badge in the dashboard.

---

## 🔌 API Reference

**Base URL:** `https://aurasign.xyz/api/v1`

All responses:
```json
{ "success": true, "data": { ... } }
{ "success": false, "error": { "message": "...", "code": "...", "status": 400 } }
```

### Platform Auth (Developer Accounts)
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/platform/auth/register` | Create developer account |
| POST | `/platform/auth/login` | Login, get JWT |
| POST | `/platform/auth/refresh` | Rotate refresh token |
| GET | `/platform/auth/me` | Get own profile |
| PATCH | `/platform/auth/me` | Update profile |
| POST | `/platform/auth/change-password` | Change password |
| POST | `/platform/auth/forgot-password` | Send reset email |
| POST | `/platform/auth/reset-password` | Reset with token |
| POST | `/platform/auth/logout` | Revoke tokens |

### Apps
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/apps` | List your apps |
| POST | `/apps` | Create app |
| GET | `/apps/:id` | Get app with stats |
| PATCH | `/apps/:id` | Update settings |
| DELETE | `/apps/:id` | Soft delete |
| GET | `/apps/:id/stats` | Auth stats |
| GET | `/apps/by-slug/:slug` | Lookup app by slug (public) |

### API Keys
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/keys` | List all keys |
| POST | `/keys` | Generate key |
| POST | `/keys/:id/rotate` | Rotate key |
| DELETE | `/keys/:id` | Revoke key |

### End-User Auth (requires X-API-Key)
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/auth/register` | Register user |
| POST | `/auth/login` | Login user |
| POST | `/auth/refresh` | Refresh token |
| GET | `/auth/me` | User profile |
| POST | `/auth/logout` | Logout |
| GET | `/auth/verify-email?token=` | Verify email |
| POST | `/auth/forgot-password` | Send reset |
| POST | `/auth/reset-password` | Reset with token |

### User Management (requires X-API-Key + scope)
| Method | Endpoint | Scope |
|--------|----------|-------|
| GET | `/users` | users:read |
| GET | `/users/:id` | users:read |
| PATCH | `/users/:id` | users:write |
| DELETE | `/users/:id` | users:write |
| POST | `/users/:id/suspend` | users:write |
| POST | `/users/:id/reinstate` | users:write |

### Admin
| Method | Endpoint | Auth |
|--------|----------|------|
| GET | `/admin/platform/stats` | Super admin |
| GET | `/admin/platform/users` | Super admin |
| GET | `/admin/platform/apps` | Super admin |
| PATCH | `/admin/platform/apps/:id` | Super admin |
| GET | `/admin/platform/audit-log` | Super admin |
| POST | `/admin/platform/plans/grant` | Super admin |
| DELETE | `/admin/platform/plans/grant/:appId` | Super admin |
| GET | `/admin/platform/plans/grants` | Super admin |
| POST | `/admin/apps/:appId/admins` | App owner |
| GET | `/admin/apps/:appId/admins` | App owner |
| DELETE | `/admin/apps/:appId/admins/:userId` | App owner |

---

## 🏭 Production Checklist

```env
NODE_ENV=production
JWT_SECRET=<64+ char random>
JWT_REFRESH_SECRET=<different 64+ char random>
BCRYPT_ROUNDS=12
BASE_URL=https://aurasign.xyz
CORS_ORIGINS=https://aurasign.xyz,https://auth.aurasign.xyz
SUPER_ADMIN_EMAIL=admin@aurasign.xyz
SUPER_ADMIN_PASSWORD=<strong unique password>
```

### PM2
```bash
npm install -g pm2
cd aurasign/backend
pm2 start src/index.js --name aurasign
pm2 save && pm2 startup
```

### Nginx (if not using Cloudflare Tunnel)
```nginx
server {
    server_name aurasign.xyz auth.aurasign.xyz;
    location / {
        proxy_pass http://localhost:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

---

## 📁 File Structure

```
aurasign/
├── backend/
│   ├── src/
│   │   ├── config/database.js    # SQLite + schema
│   │   ├── middleware/
│   │   │   ├── auth.js           # JWT, API key, scope validation
│   │   │   ├── rateLimiter.js    # Rate limiting + slowdown
│   │   │   └── validate.js       # express-validator wrapper
│   │   ├── routes/
│   │   │   ├── platform.auth.js  # Developer auth
│   │   │   ├── apps.js           # App management + slug lookup
│   │   │   ├── keys.js           # API key management
│   │   │   ├── app.auth.js       # End-user auth
│   │   │   ├── users.js          # User management
│   │   │   └── admin.js          # Super admin + plan grants
│   │   ├── utils/
│   │   │   ├── email.js          # Brevo SMTP email templates
│   │   │   ├── tokens.js         # JWT + API key generation
│   │   │   ├── audit.js          # Event logging
│   │   │   ├── response.js       # Response helpers
│   │   │   └── logger.js         # Winston logger
│   │   └── index.js              # Express server + auth portal routing
│   └── .env.example
├── frontend/
│   ├── index.html                # Developer dashboard SPA
│   └── auth-portal.html          # Per-app auth portal
├── CLOUDFLARE_SETUP.md           # Full Cloudflare Tunnel guide
└── README.md
```

---

*Built with Node.js · Express · SQLite · JWT · Brevo · AuraSign*
