// src/routes/platform.auth.js — AuraSign
const router = require('express').Router();
const bcrypt = require('bcryptjs');
const { body } = require('express-validator');
const db = require('../config/database');
const { signAccessToken, verifyRefreshToken, generateToken, hashToken, generateId } = require('../utils/tokens');
const { sendVerificationEmail, sendPasswordResetEmail, sendWelcomeEmail } = require('../utils/email');
const { success, created, error, unauthorized, notFound } = require('../utils/response');
const { logEvent } = require('../utils/audit');
const validate = require('../middleware/validate');
const { authLimiter, authSlowDown, resetLimiter } = require('../middleware/rateLimiter');
const { requirePlatformAuth } = require('../middleware/auth');

const BASE_URL = () => process.env.BASE_URL || 'http://localhost:3000';
const BCRYPT_ROUNDS = parseInt(process.env.BCRYPT_ROUNDS) || 12;
const MAX_ATTEMPTS = parseInt(process.env.MAX_LOGIN_ATTEMPTS) || 5;
const LOCKOUT_MS = (parseInt(process.env.LOCKOUT_DURATION_MINUTES) || 15) * 60 * 1000;

router.post('/register', authLimiter,
  [
    body('email').isEmail().normalizeEmail(),
    body('password').isLength({ min: 8 }).matches(/[A-Z]/).matches(/[0-9]/),
    body('first_name').trim().isLength({ min: 1, max: 50 }),
    body('last_name').trim().isLength({ min: 1, max: 50 }),
  ],
  validate,
  async (req, res) => {
    const { email, password, first_name, last_name } = req.body;
    const existing = await db.getOne('SELECT id FROM platform_users WHERE email = ?', [email]);
    if (existing) return error(res, 'An account with this email already exists', 409, 'EMAIL_TAKEN');

    const password_hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const id = generateId();
    const verification_token = generateToken();

    await db.runQuery(
      `INSERT INTO platform_users (id, email, password_hash, first_name, last_name, verification_token) VALUES (?, ?, ?, ?, ?, ?)`,
      [id, email, password_hash, first_name, last_name, hashToken(verification_token)]
    );

    await sendVerificationEmail(email, verification_token, BASE_URL());
    await logEvent({ userId: id, eventType: 'platform_register', ipAddress: req.ip, metadata: { email } });

    return created(res, {
      message: 'Account created. Please check your email to verify.',
      user: { id, email, first_name, last_name },
    });
  }
);

router.post('/login', authLimiter, authSlowDown,
  [body('email').isEmail().normalizeEmail(), body('password').notEmpty()],
  validate,
  async (req, res) => {
    const { email, password } = req.body;
    const user = await db.getOne('SELECT * FROM platform_users WHERE email = ?', [email]);

    if (!user) {
      await logEvent({ eventType: 'platform_login_failed', ipAddress: req.ip, metadata: { email }, status: 'failure' });
      return unauthorized(res, 'Invalid email or password');
    }

    if (user.locked_until && user.locked_until > Math.floor(Date.now() / 1000)) {
      const remaining = Math.ceil((user.locked_until - Date.now() / 1000) / 60);
      return error(res, `Account locked. Try again in ${remaining} minutes.`, 423, 'ACCOUNT_LOCKED');
    }

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      const attempts = user.login_attempts + 1;
      await db.runQuery(
        'UPDATE platform_users SET login_attempts = ?, locked_until = ? WHERE id = ?',
        [attempts, attempts >= MAX_ATTEMPTS ? Math.floor((Date.now() + LOCKOUT_MS) / 1000) : null, user.id]
      );
      await logEvent({ userId: user.id, eventType: 'platform_login_failed', ipAddress: req.ip, metadata: { attempts }, status: 'failure' });
      return unauthorized(res, 'Invalid email or password');
    }

    await db.runQuery('UPDATE platform_users SET login_attempts = 0, locked_until = NULL WHERE id = ?', [user.id]);

    const accessToken = signAccessToken({ sub: user.id, type: 'platform', role: user.role });
    const refreshRaw = generateToken();
    const expiresAt = Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60;

    await db.runQuery(
      'INSERT INTO refresh_tokens (id, user_id, app_id, token_hash, expires_at) VALUES (?, ?, ?, ?, ?)',
      [generateId(), user.id, 'platform', hashToken(refreshRaw), expiresAt]
    );

    await logEvent({ userId: user.id, eventType: 'platform_login', ipAddress: req.ip, userAgent: req.headers['user-agent'] });

    return success(res, {
      access_token: accessToken,
      refresh_token: refreshRaw,
      expires_in: 3600,
      token_type: 'Bearer',
      user: {
        id: user.id, email: user.email,
        first_name: user.first_name, last_name: user.last_name,
        role: user.role, is_verified: !!user.is_verified, totp_enabled: !!user.totp_enabled,
      },
    });
  }
);

router.post('/refresh', async (req, res) => {
  const { refresh_token } = req.body;
  if (!refresh_token) return unauthorized(res, 'Refresh token required');
  try {
    const payload = verifyRefreshToken(refresh_token);
    const stored = await db.getOne('SELECT * FROM refresh_tokens WHERE token_hash = ? AND revoked = 0', [hashToken(refresh_token)]);
    if (!stored || stored.expires_at < Math.floor(Date.now() / 1000)) return unauthorized(res, 'Invalid or expired refresh token');

    const user = await db.getOne('SELECT * FROM platform_users WHERE id = ?', [payload.sub]);
    if (!user) return unauthorized(res, 'User not found');

    await db.runQuery('UPDATE refresh_tokens SET revoked = 1 WHERE id = ?', [stored.id]);

    const accessToken = signAccessToken({ sub: user.id, type: 'platform', role: user.role });
    const refreshRaw = generateToken();
    const expiresAt = Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60;
    await db.runQuery(
      'INSERT INTO refresh_tokens (id, user_id, app_id, token_hash, expires_at) VALUES (?, ?, ?, ?, ?)',
      [generateId(), user.id, 'platform', hashToken(refreshRaw), expiresAt]
    );

    return success(res, { access_token: accessToken, refresh_token: refreshRaw, expires_in: 3600 });
  } catch { return unauthorized(res, 'Invalid refresh token'); }
});

router.get('/verify-email', async (req, res) => {
  const { token } = req.query;
  if (!token) return error(res, 'Token required');
  const hash = hashToken(token);
  const user = await db.getOne('SELECT * FROM platform_users WHERE verification_token = ?', [hash]);
  if (!user) return error(res, 'Invalid or expired token', 400, 'INVALID_TOKEN');

  await db.runQuery('UPDATE platform_users SET is_verified = 1, verification_token = NULL WHERE id = ?', [user.id]);
  await sendWelcomeEmail(user.email, user.first_name);
  await logEvent({ userId: user.id, eventType: 'platform_email_verified' });

  // Redirect to dashboard
  res.redirect(`${BASE_URL()}/?verified=1`);
});

router.post('/forgot-password', resetLimiter,
  [body('email').isEmail().normalizeEmail()], validate,
  async (req, res) => {
    const { email } = req.body;
    const user = await db.getOne('SELECT id FROM platform_users WHERE email = ?', [email]);
    if (user) {
      const token = generateToken();
      const expires = Math.floor(Date.now() / 1000) + 3600;
      await db.runQuery('UPDATE platform_users SET reset_token = ?, reset_token_expires = ? WHERE id = ?', [hashToken(token), expires, user.id]);
      await sendPasswordResetEmail(email, token, BASE_URL());
      await logEvent({ userId: user.id, eventType: 'platform_password_reset_requested', ipAddress: req.ip });
    }
    return success(res, { message: 'If an account exists with that email, a reset link has been sent.' });
  }
);

router.post('/reset-password',
  [body('token').notEmpty(), body('password').isLength({ min: 8 }).matches(/[A-Z]/).matches(/[0-9]/)],
  validate,
  async (req, res) => {
    const { token, password } = req.body;
    const user = await db.getOne(
      'SELECT * FROM platform_users WHERE reset_token = ? AND reset_token_expires > ?',
      [hashToken(token), Math.floor(Date.now() / 1000)]
    );
    if (!user) return error(res, 'Invalid or expired reset token', 400, 'INVALID_TOKEN');

    const password_hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    await db.runQuery('UPDATE platform_users SET password_hash = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?', [password_hash, user.id]);
    await db.runQuery('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?', [user.id]);
    await logEvent({ userId: user.id, eventType: 'platform_password_reset', ipAddress: req.ip });

    return success(res, { message: 'Password reset successfully. Please log in.' });
  }
);

router.get('/me', requirePlatformAuth, async (req, res) => {
  const u = req.platformUser;
  return success(res, {
    id: u.id, email: u.email, first_name: u.first_name, last_name: u.last_name,
    role: u.role, is_verified: !!u.is_verified, totp_enabled: !!u.totp_enabled, created_at: u.created_at,
  });
});

router.post('/logout', requirePlatformAuth, async (req, res) => {
  const { refresh_token } = req.body;
  if (refresh_token) await db.runQuery('UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?', [hashToken(refresh_token)]);
  await logEvent({ userId: req.platformUser.id, eventType: 'platform_logout', ipAddress: req.ip });
  return success(res, { message: 'Logged out successfully' });
});

// Change password
router.post('/change-password', requirePlatformAuth,
  [body('current_password').notEmpty(), body('new_password').isLength({ min: 8 }).matches(/[A-Z]/).matches(/[0-9]/)],
  validate,
  async (req, res) => {
    const { current_password, new_password } = req.body;
    const user = await db.getOne('SELECT * FROM platform_users WHERE id = ?', [req.platformUser.id]);
    const valid = await bcrypt.compare(current_password, user.password_hash);
    if (!valid) return error(res, 'Current password is incorrect', 400, 'WRONG_PASSWORD');
    const password_hash = await bcrypt.hash(new_password, BCRYPT_ROUNDS);
    await db.runQuery('UPDATE platform_users SET password_hash = ? WHERE id = ?', [password_hash, user.id]);
    await logEvent({ userId: user.id, eventType: 'platform_password_changed', ipAddress: req.ip });
    return success(res, { message: 'Password changed successfully' });
  }
);

// Update profile
router.patch('/me', requirePlatformAuth,
  [body('first_name').optional().trim().isLength({ min: 1, max: 50 }), body('last_name').optional().trim().isLength({ min: 1, max: 50 })],
  validate,
  async (req, res) => {
    const { first_name, last_name } = req.body;
    const updates = []; const values = [];
    if (first_name) { updates.push('first_name = ?'); values.push(first_name); }
    if (last_name) { updates.push('last_name = ?'); values.push(last_name); }
    if (updates.length === 0) return error(res, 'No fields to update');
    values.push(req.platformUser.id);
    await db.runQuery(`UPDATE platform_users SET ${updates.join(', ')} WHERE id = ?`, values);
    const updated = await db.getOne('SELECT id, email, first_name, last_name, role FROM platform_users WHERE id = ?', [req.platformUser.id]);
    return success(res, updated);
  }
);

module.exports = router;
