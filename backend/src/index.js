// src/index.js — AuraSign API Server
require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const morgan = require('morgan');
const compression = require('compression');
const path = require('path');
const fs = require('fs');

const logger = require('./utils/logger');
const { initSchema } = require('./config/database');
const { apiLimiter } = require('./middleware/rateLimiter');

const platformAuthRoutes = require('./routes/platform.auth');
const appsRoutes = require('./routes/apps');
const keysRoutes = require('./routes/keys');
const appAuthRoutes = require('./routes/app.auth');
const usersRoutes = require('./routes/users');
const adminRoutes = require('./routes/admin');

const app = express();
const PORT = process.env.PORT || 3000;

if (!fs.existsSync('logs')) fs.mkdirSync('logs');

app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' }, contentSecurityPolicy: false }));

// ── CORS ──────────────────────────────────────────────────────────────
// Parse allowed origins from env, stripping any trailing slashes.
const rawOrigins = process.env.CORS_ORIGINS || '*';
const allowedOrigins = rawOrigins.split(',').map(s => s.trim().replace(/\/$/, ''));
const corsWildcard = allowedOrigins.includes('*');

app.use(cors({
  origin: corsWildcard
    ? '*'
    : (origin, cb) => {
        // Allow requests with no Origin header (server-to-server, curl, health checks, etc.)
        if (!origin) return cb(null, true);
        if (allowedOrigins.includes(origin.replace(/\/$/, ''))) return cb(null, true);
        logger.warn(`CORS blocked origin: ${origin}`);
        cb(new Error('Not allowed by CORS'));
      },
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Authorization', 'Content-Type', 'X-API-Key', 'X-App-ID'],
  // credentials cannot be used with a wildcard origin — only set it when origins are explicit
  credentials: !corsWildcard,
}));

// Ensure preflight OPTIONS requests are handled before any other middleware
app.options('*', cors());
// ─────────────────────────────────────────────────────────────────────

app.use(compression());
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(morgan('combined', { stream: { write: (msg) => logger.info(msg.trim()) } }));
app.set('trust proxy', 1);
app.use('/api/', apiLimiter);

app.get('/health', (req, res) => {
  res.json({ status: 'ok', service: 'AuraSign API', version: '1.0.0', timestamp: new Date().toISOString(), uptime: Math.floor(process.uptime()) });
});

// Serve static frontend
const frontendPath = path.join(__dirname, '../../frontend');
if (fs.existsSync(frontendPath)) {
  app.use(express.static(frontendPath));
}

const API = '/api/v1';

app.use(`${API}/platform/auth`, platformAuthRoutes);
app.use(`${API}/apps`, appsRoutes);
app.use(`${API}/keys`, keysRoutes);
app.use(`${API}/admin`, adminRoutes);
app.use(`${API}/auth`, appAuthRoutes);
app.use(`${API}/users`, usersRoutes);

app.get(`${API}`, (req, res) => {
  res.json({
    service: 'AuraSign Authentication API',
    version: '1.0.0',
    website: 'https://aurasign.xyz',
    endpoints: {
      platform_auth: `${API}/platform/auth`,
      apps: `${API}/apps`,
      keys: `${API}/keys`,
      auth: `${API}/auth`,
      users: `${API}/users`,
      admin: `${API}/admin`,
    },
  });
});

// ── Auth Portal subdomain routing ──────────────────────────────────────
app.get('/auth/:slug', (req, res) => {
  res.sendFile(path.join(frontendPath, 'auth-portal.html'));
});
app.get('/auth/:slug/*', (req, res) => {
  res.sendFile(path.join(frontendPath, 'auth-portal.html'));
});

// SPA fallback — detect auth subdomain by Host header
if (fs.existsSync(frontendPath)) {
  app.get('*', (req, res) => {
    if (req.path.startsWith('/api/')) return;
    const host = req.headers.host || '';
    if (host.startsWith('auth.')) {
      // auth.aurasign.xyz/ai-cfo → serve auth portal
      // The slug is the first path segment
      res.sendFile(path.join(frontendPath, 'auth-portal.html'));
    } else {
      res.sendFile(path.join(frontendPath, 'index.html'));
    }
  });
}

app.use((err, req, res, next) => {
  logger.error('Unhandled error:', err);
  if (err.message === 'Not allowed by CORS') return res.status(403).json({ success: false, error: { message: 'CORS not allowed', status: 403 } });
  res.status(500).json({ success: false, error: { message: 'Internal server error', status: 500, code: 'INTERNAL_ERROR' } });
});

app.use('/api/*', (req, res) => {
  res.status(404).json({ success: false, error: { message: 'Endpoint not found', status: 404 } });
});

async function seedSuperAdmin() {
  const db = require('./config/database');
  const bcrypt = require('bcryptjs');
  const { generateId } = require('./utils/tokens');
  const email = process.env.SUPER_ADMIN_EMAIL || 'admin@aurasign.xyz';
  const existing = await db.getOne('SELECT id FROM platform_users WHERE email = ?', [email]);
  if (!existing) {
    const password = process.env.SUPER_ADMIN_PASSWORD || 'ChangeMe123!';
    const hash = await bcrypt.hash(password, 12);
    await db.runQuery(
      `INSERT INTO platform_users (id, email, password_hash, first_name, last_name, role, is_verified) VALUES (?, ?, ?, 'Super', 'Admin', 'super_admin', 1)`,
      [generateId(), email, hash]
    );
    logger.info(`✦ Super admin created: ${email}`);
  }
}

async function start() {
  try {
    await initSchema();
    await seedSuperAdmin();
    app.listen(PORT, () => {
      logger.info(`✦ AuraSign API running on port ${PORT}`);
      logger.info(`🌍 Environment: ${process.env.NODE_ENV || 'development'}`);
      logger.info(`🔗 Base URL: ${process.env.BASE_URL || 'http://localhost:' + PORT}`);
    });
  } catch (err) {
    logger.error('Failed to start server:', err);
    process.exit(1);
  }
}

start();
module.exports = app;
