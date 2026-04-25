// src/middleware/auth.js
const { verifyAccessToken, hashApiKey } = require('../utils/tokens');
const { unauthorized, forbidden } = require('../utils/response');
const db = require('../config/database');

/**
 * requirePlatformAuth — verifies JWT for platform users (developers using the dashboard)
 */
async function requirePlatformAuth(req, res, next) {
  try {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      return unauthorized(res, 'Missing or invalid Authorization header');
    }
    const token = header.slice(7);
    const payload = verifyAccessToken(token);
    if (payload.type !== 'platform') {
      return unauthorized(res, 'Invalid token type');
    }
    const user = await db.getOne('SELECT * FROM platform_users WHERE id = ?', [payload.sub]);
    if (!user) return unauthorized(res, 'User not found');
    req.platformUser = user;
    next();
  } catch (err) {
    return unauthorized(res, 'Invalid or expired token');
  }
}

/**
 * requireSuperAdmin — platform user must have super_admin role
 */
function requireSuperAdmin(req, res, next) {
  if (!req.platformUser || req.platformUser.role !== 'super_admin') {
    return forbidden(res, 'Super admin access required');
  }
  next();
}

/**
 * requireAppAuth — authenticates end-users of a specific app via JWT
 */
async function requireAppAuth(req, res, next) {
  try {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      return unauthorized(res, 'Missing Authorization header');
    }
    const token = header.slice(7);
    const payload = verifyAccessToken(token);
    if (payload.type !== 'app_user') {
      return unauthorized(res, 'Invalid token type');
    }
    const user = await db.getOne('SELECT * FROM app_users WHERE id = ? AND app_id = ?', [payload.sub, payload.appId]);
    if (!user) return unauthorized(res, 'User not found');
    if (user.status === 'suspended') return forbidden(res, 'Account suspended');
    req.appUser = user;
    req.appId = payload.appId;
    next();
  } catch (err) {
    return unauthorized(res, 'Invalid or expired token');
  }
}

/**
 * requireApiKey — validates API key in X-API-Key or Authorization: ApiKey headers
 */
async function requireApiKey(req, res, next) {
  try {
    const raw =
      req.headers['x-api-key'] ||
      (req.headers.authorization?.startsWith('ApiKey ') ? req.headers.authorization.slice(7) : null);

    if (!raw) return unauthorized(res, 'API key required (X-API-Key header)');

    const hash = hashApiKey(raw);
    const key = await db.getOne(
      `SELECT k.*, a.status as app_status FROM api_keys k
       JOIN apps a ON k.app_id = a.id
       WHERE k.key_hash = ?`,
      [hash]
    );

    if (!key) return unauthorized(res, 'Invalid API key');
    if (key.status === 'revoked') return unauthorized(res, 'API key has been revoked');
    if (key.expires_at && key.expires_at < Math.floor(Date.now() / 1000)) {
      return unauthorized(res, 'API key has expired');
    }
    if (key.app_status !== 'active') return forbidden(res, 'Application is suspended');

    // Update last_used + request_count asynchronously
    db.runQuery(
      'UPDATE api_keys SET last_used = ?, request_count = request_count + 1 WHERE id = ?',
      [Math.floor(Date.now() / 1000), key.id]
    ).catch(() => {});

    req.apiKey = key;
    req.appId = key.app_id;
    next();
  } catch (err) {
    return unauthorized(res, 'API key authentication failed');
  }
}

/**
 * requireScope — checks that an API key has the required scope
 * Usage: requireScope('users:read')
 */
function requireScope(scope) {
  return (req, res, next) => {
    if (!req.apiKey) return forbidden(res, 'API key required');
    const scopes = JSON.parse(req.apiKey.scopes || '[]');
    const has = scopes.includes(scope) || scopes.includes('*') || scopes.includes(scope.split(':')[0] + ':*');
    if (!has) return forbidden(res, `Insufficient scope. Required: ${scope}`);
    next();
  };
}

/**
 * requireAppOwner — verifies that the authenticated platform user owns the app
 */
async function requireAppOwner(req, res, next) {
  const appId = req.params.appId || req.body.app_id;
  const app = await db.getOne('SELECT * FROM apps WHERE id = ?', [appId]);
  if (!app) return forbidden(res, 'App not found');
  if (app.owner_id !== req.platformUser.id && req.platformUser.role !== 'super_admin') {
    return forbidden(res, 'You do not own this app');
  }
  req.app = app;
  next();
}

module.exports = {
  requirePlatformAuth,
  requireSuperAdmin,
  requireAppAuth,
  requireApiKey,
  requireScope,
  requireAppOwner,
};
