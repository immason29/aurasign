# 🌐 Cloudflare Tunnel Setup for aurasign.xyz

This guide sets up Cloudflare Tunnel to expose your local AuraSign server at:
- `https://aurasign.xyz` → main dashboard
- `https://auth.aurasign.xyz` → auth portal for all apps

## Prerequisites

- Your domain `aurasign.xyz` is **added to Cloudflare** (free plan works)
- Cloudflare nameservers are active for the domain
- AuraSign server is running locally on port 3000

---

## Step 1: Install cloudflared

### Linux (Ubuntu/Debian)
```bash
curl -L https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb -o cloudflared.deb
sudo dpkg -i cloudflared.deb
cloudflared --version
```

### macOS
```bash
brew install cloudflared
```

### Windows
Download from: https://github.com/cloudflare/cloudflared/releases/latest
Get `cloudflared-windows-amd64.exe`, rename to `cloudflared.exe`, add to PATH.

---

## Step 2: Authenticate with Cloudflare

```bash
cloudflared tunnel login
```

A browser window will open. Log in to your Cloudflare account and **authorize the `aurasign.xyz` domain**.

This creates a certificate at `~/.cloudflared/cert.pem`.

---

## Step 3: Create the Tunnel

```bash
cloudflared tunnel create aurasign
```

This outputs a **Tunnel ID** like: `abc12345-xxxx-xxxx-xxxx-xxxxxxxxxxxx`

Copy that ID — you'll need it in Step 5.

List your tunnels anytime:
```bash
cloudflared tunnel list
```

---

## Step 4: Configure DNS in Cloudflare

### Option A: Via CLI (recommended)

```bash
# Root domain → tunnel
cloudflared tunnel route dns aurasign aurasign.xyz

# Auth subdomain → same tunnel
cloudflared tunnel route dns aurasign auth.aurasign.xyz
```

### Option B: Via Cloudflare Dashboard

1. Go to **Cloudflare Dashboard → aurasign.xyz → DNS**
2. Add two CNAME records:

| Type  | Name | Content                                      | Proxy |
|-------|------|----------------------------------------------|-------|
| CNAME | @    | `<TUNNEL_ID>.cfargotunnel.com`               | ✅ Yes |
| CNAME | auth | `<TUNNEL_ID>.cfargotunnel.com`               | ✅ Yes |

Replace `<TUNNEL_ID>` with your actual tunnel ID from Step 3.

---

## Step 5: Create Tunnel Config File

Create `~/.cloudflared/config.yml`:

```yaml
tunnel: <YOUR-TUNNEL-ID>
credentials-file: /home/<YOUR-USER>/.cloudflared/<YOUR-TUNNEL-ID>.json

ingress:
  # Main dashboard + API
  - hostname: aurasign.xyz
    service: http://localhost:3000

  # Auth portal subdomain (same backend, different subdomain)
  - hostname: auth.aurasign.xyz
    service: http://localhost:3000

  # Catch-all (required)
  - service: http_status:404
```

**Important:** Replace:
- `<YOUR-TUNNEL-ID>` with your tunnel ID
- `<YOUR-USER>` with your Linux username

---

## Step 6: Update AuraSign .env

```env
BASE_URL=https://aurasign.xyz
AUTH_SUBDOMAIN_BASE=auth.aurasign.xyz
CORS_ORIGINS=https://aurasign.xyz,https://auth.aurasign.xyz
```

---

## Step 7: Run the Tunnel

### Test (foreground, shows logs):
```bash
cloudflared tunnel run aurasign
```

Visit https://aurasign.xyz — you should see the AuraSign dashboard.

---

## Step 8: Run as System Service (Production)

### Linux (systemd)

```bash
sudo cloudflared service install
sudo systemctl enable cloudflared
sudo systemctl start cloudflared
sudo systemctl status cloudflared
```

The systemd service reads `~/.cloudflared/config.yml` automatically.

### Check logs:
```bash
sudo journalctl -u cloudflared -f
```

### macOS (launchd)
```bash
sudo cloudflared service install
```

### Windows (Service)
```cmd
cloudflared service install
sc start cloudflared
```

---

## Step 9: SSL/TLS Settings in Cloudflare

1. Go to **Cloudflare Dashboard → aurasign.xyz → SSL/TLS**
2. Set encryption mode to **Full** (or Full (Strict))
3. Under **Edge Certificates**, enable:
   - ✅ Always Use HTTPS
   - ✅ Automatic HTTPS Rewrites
   - ✅ HTTP Strict Transport Security (HSTS) — optional but recommended

---

## Full Start Sequence

```bash
# 1. Start AuraSign backend
cd /path/to/aurasign/backend
npm start

# 2. Start tunnel (if not running as service)
cloudflared tunnel run aurasign
```

Or with PM2:

```bash
pm2 start npm --name aurasign -- start
pm2 save
pm2 startup
```

---

## Troubleshooting

**Tunnel not connecting:**
```bash
cloudflared tunnel info aurasign
```

**Reset tunnel credentials:**
```bash
cloudflared tunnel delete aurasign
cloudflared tunnel create aurasign
```

**Check DNS propagation:**
```bash
dig aurasign.xyz
dig auth.aurasign.xyz
```

**Auth portal not loading for a slug:**
- Make sure the app's slug exists in the dashboard
- Visit: `https://auth.aurasign.xyz/auth/your-app-slug`

---

## How the Auth Subdomain Works

```
User visits: https://auth.aurasign.xyz/auth/my-app
      ↓
Cloudflare routes to: localhost:3000
      ↓
Express serves: frontend/auth-portal.html
      ↓
JavaScript reads slug from URL: "my-app"
      ↓
Calls: GET /api/v1/apps/by-slug/my-app
      ↓
Loads app config, renders branded login form
      ↓
User logs in via: POST /api/v1/auth/login (with app's API key)
      ↓
Token returned, redirect to app's domain
```

