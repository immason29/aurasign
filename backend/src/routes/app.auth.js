// src/routes/app.auth.js — AuraSign end-user auth
const router = require('express').Router();
const bcrypt = require('bcryptjs');
const { body } = require('express-validator');
const db = require('../config/database');
const { signAccessToken, verifyRefreshToken, generateToken, hashToken, generateId } = require('../utils/tokens');
const { sendAppUserVerificationEmail, sendAppPasswordResetEmail } = require('../utils/email');
const { success, created, error, unauthorized, notFound, forbidden } = require('../utils/response');
const { logEvent } = require('../utils/audit');
const validate = require('../middleware/validate');
const { requireApiKey, requireAppAuth } = require('../middleware/auth');
const { authLimiter, authSlowDown, resetLimiter } = require('../middleware/rateLimiter');

const BASE_URL = () => process.env.BASE_URL || 'http://localhost:3000';
const BCRYPT_ROUNDS = parseInt(process.env.BCRYPT_ROUNDS) || 12;
const MAX_ATTEMPTS = parseInt(process.env.MAX_LOGIN_ATTEMPTS) || 5;
const LOCKOUT_MS = (parseInt(process.env.LOCKOUT_DURATION_MINUTES) || 15) * 60 * 1000;

router.use(requireApiKey);

// POST /auth/register
router.post('/register', authLimiter,
  [
    body('email').isEmail().normalizeEmail(),
    body('password').isLength({ min: 8 }),
    body('first_name').optional().trim().isLength({ max: 50 }),
    body('last_name').optional().trim().isLength({ max: 50 }),
    body('metadata').optional().isObject(),
  ],
  validate,
  async (req, res) => {
    const { email, password, first_name, last_name, metadata = {} } = req.body;
    const appId = req.appId;

    const app = await db.getOne('SELECT * FROM apps WHERE id = ? AND status = ?', [appId, 'active']);
    if (!app) return error(res, 'App not found or suspended', 404, 'APP_NOT_FOUND');

    if (!app.allow_public_signup) {
      return error(res, 'Public registration is disabled for this app', 403, 'SIGNUP_DISABLED');
    }

    if (app.allowed_domains) {
      const domains = JSON.parse(app.allowed_domains);
      const emailDomain = email.split('@')[1];
      if (domains.length > 0 && !domains.includes(emailDomain)) {
        return error(res, 'Registration is restricted to specific email domains', 403, 'DOMAIN_NOT_ALLOWED');
      }
    }

    const existing = await db.getOne('SELECT id FROM app_users WHERE app_id = ? AND email = ?', [appId, email]);
    if (existing) return error(res, 'User already exists', 409, 'USER_EXISTS');

    const password_hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const id = generateId();
    const verificationToken = generateToken();
    const status = app.require_email_verify ? 'pending' : 'active';
    const is_verified = app.require_email_verify ? 0 : 1;

    await db.runQuery(
      `INSERT INTO app_users (id, app_id, email, password_hash, first_name, last_name, status, is_verified, verification_token, metadata)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [id, appId, email, password_hash, first_name || null, last_name || null,
       status, is_verified, hashToken(verificationToken), JSON.stringify(metadata)]
    );

    if (app.require_email_verify) {
      await sendAppUserVerificationEmail(email, verificationToken, BASE_URL(), app.name, app.slug);
    }

    await logEvent({ appId, userId: id, eventType: 'user_register', ipAddress: req.ip, metadata: { email } });

    return created(res, {
      user: { id, email, first_name, last_name, status, is_verified: !!is_verified },
      message: app.require_email_verify ? 'Account created. Please verify your email.' : 'Account created successfully.',
    });
  }
);

// POST /auth/login
router.post('/login', authLimiter, authSlowDown,
  [body('email').isEmail().normalizeEmail(), body('password').notEmpty()],
  validate,
  async (req, res) => {
    const { email, password } = req.body;
    const appId = req.appId;

    const user = await db.getOne('SELECT * FROM app_users WHERE app_id = ? AND email = ?', [appId, email]);
    if (!user) {
      await logEvent({ appId, eventType: 'user_login_failed', ipAddress: req.ip, metadata: { email }, status: 'failure' });
      return unauthorized(res, 'Invalid credentials');
    }

    if (user.status === 'suspended') return error(res, 'Account has been suspended', 403, 'ACCOUNT_SUSPENDED');

    if (user.locked_until && user.locked_until > Math.floor(Date.now() / 1000)) {
      const remaining = Math.ceil((user.locked_until - Date.now() / 1000) / 60);
      return error(res, `Account locked. Try again in ${remaining} minutes.`, 423, 'ACCOUNT_LOCKED');
    }

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      const attempts = user.login_attempts + 1;
      await db.runQuery(
        'UPDATE app_users SET login_attempts = ?, locked_until = ? WHERE id = ?',
        [attempts, attempts >= MAX_ATTEMPTS ? Math.floor((Date.now() + LOCKOUT_MS) / 1000) : null, user.id]
      );
      await logEvent({ appId, userId: user.id, eventType: 'user_login_failed', ipAddress: req.ip, status: 'failure' });
      return unauthorized(res, 'Invalid credentials');
    }

    await db.runQuery('UPDATE app_users SET login_attempts = 0, locked_until = NULL, last_active = ? WHERE id = ?',
      [Math.floor(Date.now() / 1000), user.id]);

    const accessToken = signAccessToken({ sub: user.id, type: 'app_user', appId, role: user.role });
    const refreshRaw = generateToken();
    const expiresAt = Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60;

    await db.runQuery(
      'INSERT INTO refresh_tokens (id, user_id, app_id, token_hash, expires_at) VALUES (?, ?, ?, ?, ?)',
      [generateId(), user.id, appId, hashToken(refreshRaw), expiresAt]
    );

    await logEvent({ appId, userId: user.id, eventType: 'user_login', ipAddress: req.ip, userAgent: req.headers['user-agent'] });

    return success(res, {
      access_token: accessToken,
      refresh_token: refreshRaw,
      expires_in: 3600,
      token_type: 'Bearer',
      user: {
        id: user.id, email: user.email,
        first_name: user.first_name, last_name: user.last_name,
        role: user.role, is_verified: !!user.is_verified,
        metadata: JSON.parse(user.metadata || '{}'),
      },
    });
  }
);

// POST /auth/refresh
router.post('/refresh', async (req, res) => {
  const { refresh_token } = req.body;
  if (!refresh_token) return unauthorized(res, 'Refresh token required');
  try {
    const payload = verifyRefreshToken(refresh_token);
    const stored = await db.getOne(
      'SELECT * FROM refresh_tokens WHERE token_hash = ? AND app_id = ? AND revoked = 0',
      [hashToken(refresh_token), req.appId]
    );
    if (!stored || stored.expires_at < Math.floor(Date.now() / 1000)) return unauthorized(res, 'Invalid or expired refresh token');

    const user = await db.getOne('SELECT * FROM app_users WHERE id = ? AND app_id = ?', [payload.sub, req.appId]);
    if (!user) return unauthorized(res, 'User not found');

    await db.runQuery('UPDATE refresh_tokens SET revoked = 1 WHERE id = ?', [stored.id]);

    const accessToken = signAccessToken({ sub: user.id, type: 'app_user', appId: req.appId, role: user.role });
    const refreshRaw = generateToken();
    const expiresAt = Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60;
    await db.runQuery(
      'INSERT INTO refresh_tokens (id, user_id, app_id, token_hash, expires_at) VALUES (?, ?, ?, ?, ?)',
      [generateId(), user.id, req.appId, hashToken(refreshRaw), expiresAt]
    );

    return success(res, { access_token: accessToken, refresh_token: refreshRaw, expires_in: 3600 });
  } catch { return unauthorized(res, 'Invalid refresh token'); }
});

// GET /auth/me
router.get('/me', requireAppAuth, async (req, res) => {
  const u = req.appUser;
  return success(res, {
    id: u.id, email: u.email, first_name: u.first_name, last_name: u.last_name,
    role: u.role, status: u.status, is_verified: !!u.is_verified,
    metadata: JSON.parse(u.metadata || '{}'), last_active: u.last_active, created_at: u.created_at,
  });
});

// GET /auth/verify-email
router.get('/verify-email', async (req, res) => {
  const { token } = req.query;
  if (!token) return error(res, 'Token required');
  const hash = hashToken(token);
  const user = await db.getOne('SELECT * FROM app_users WHERE verification_token = ? AND app_id = ?', [hash, req.appId]);
  if (!user) return error(res, 'Invalid or expired token', 400, 'INVALID_TOKEN');

  await db.runQuery("UPDATE app_users SET is_verified = 1, status = 'active', verification_token = NULL WHERE id = ?", [user.id]);
  await logEvent({ appId: req.appId, userId: user.id, eventType: 'user_email_verified' });

  // Redirect to app's auth page after verify
  const app = await db.getOne('SELECT slug, domain FROM apps WHERE id = ?', [req.appId]);
  const redirectTo = app?.domain
    ? `${app.domain}?verified=1`
    : `${BASE_URL()}/auth/${app?.slug || ''}?verified=1`;
  res.redirect(redirectTo);
});

// POST /auth/forgot-password
router.post('/forgot-password', resetLimiter,
  [body('email').isEmail().normalizeEmail()], validate,
  async (req, res) => {
    const { email } = req.body;
    const user = await db.getOne('SELECT * FROM app_users WHERE app_id = ? AND email = ?', [req.appId, email]);
    if (user) {
      const app = await db.getOne('SELECT name, slug FROM apps WHERE id = ?', [req.appId]);
      const token = generateToken();
      const expires = Math.floor(Date.now() / 1000) + 3600;
      await db.runQuery('UPDATE app_users SET reset_token = ?, reset_token_expires = ? WHERE id = ?',
        [hashToken(token), expires, user.id]);
      await sendAppPasswordResetEmail(email, token, BASE_URL(), app.name, app.slug);
    }
    return success(res, { message: 'If an account exists, a reset link has been sent.' });
  }
);

// POST /auth/reset-password
router.post('/reset-password',
  [body('token').notEmpty(), body('password').isLength({ min: 8 })],
  validate,
  async (req, res) => {
    const { token, password } = req.body;
    const user = await db.getOne(
      'SELECT * FROM app_users WHERE reset_token = ? AND reset_token_expires > ? AND app_id = ?',
      [hashToken(token), Math.floor(Date.now() / 1000), req.appId]
    );
    if (!user) return error(res, 'Invalid or expired reset token', 400, 'INVALID_TOKEN');
    const password_hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    await db.runQuery('UPDATE app_users SET password_hash = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?',
      [password_hash, user.id]);
    await db.runQuery('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND app_id = ?', [user.id, req.appId]);
    return success(res, { message: 'Password reset successfully.' });
  }
);

// POST /auth/logout
router.post('/logout', requireAppAuth, async (req, res) => {
  const { refresh_token } = req.body;
  if (refresh_token) {
    await db.runQuery('UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ? AND app_id = ?',
      [hashToken(refresh_token), req.appId]);
  }
  await logEvent({ appId: req.appId, userId: req.appUser.id, eventType: 'user_logout', ipAddress: req.ip });
  return success(res, { message: 'Logged out' });
});

module.exports = router;
