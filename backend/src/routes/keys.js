// src/routes/keys.js
const router = require('express').Router();
const { body } = require('express-validator');
const { requirePlatformAuth } = require('../middleware/auth');
const { success, created, error, notFound, forbidden } = require('../utils/response');
const { generateApiKey, generateId } = require('../utils/tokens');
const { logEvent } = require('../utils/audit');
const validate = require('../middleware/validate');
const db = require('../config/database');

async function checkAppOwnership(appId, userId, role) {
  const app = await db.getOne('SELECT * FROM apps WHERE id = ? AND status != ?', [appId, 'deleted']);
  if (!app) return null;
  if (app.owner_id !== userId && role !== 'super_admin') return false;
  return app;
}

// ── GET /keys — list all keys for platform user's apps ──────────────────
router.get('/', requirePlatformAuth, async (req, res) => {
  const { app_id } = req.query;
  let sql, params;

  if (app_id) {
    const app = await checkAppOwnership(app_id, req.platformUser.id, req.platformUser.role);
    if (!app) return forbidden(res, 'Not authorized or app not found');
    sql = 'SELECT k.*, a.name as app_name FROM api_keys k JOIN apps a ON k.app_id = a.id WHERE k.app_id = ? ORDER BY k.created_at DESC';
    params = [app_id];
  } else {
    sql = `SELECT k.*, a.name as app_name FROM api_keys k
           JOIN apps a ON k.app_id = a.id
           WHERE a.owner_id = ? ORDER BY k.created_at DESC`;
    params = [req.platformUser.id];
  }

  const keys = await db.getAll(sql, params);
  return success(res, {
    keys: keys.map(k => ({ ...k, scopes: JSON.parse(k.scopes || '[]') }))
  });
});

// ── POST /keys — generate new API key ──────────────────────────────────
router.post('/',
  requirePlatformAuth,
  [
    body('app_id').notEmpty(),
    body('name').trim().isLength({ min: 1, max: 100 }),
    body('type').optional().isIn(['live', 'test']),
    body('scopes').optional().isArray(),
    body('rate_limit').optional().isInt({ min: 1, max: 100000 }),
    body('expires_at').optional().isISO8601(),
  ],
  validate,
  async (req, res) => {
    const { app_id, name, type = 'live', scopes = ['auth:*'], rate_limit = 1000, expires_at } = req.body;

    const app = await checkAppOwnership(app_id, req.platformUser.id, req.platformUser.role);
    if (app === null) return notFound(res, 'App');
    if (app === false) return forbidden(res, 'Not authorized');

    const { key, preview, hash } = generateApiKey(type);
    const id = generateId();
    const expiresAtTs = expires_at ? Math.floor(new Date(expires_at).getTime() / 1000) : null;

    await db.runQuery(
      `INSERT INTO api_keys (id, app_id, created_by, name, key_hash, key_preview, type, scopes, rate_limit, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [id, app_id, req.platformUser.id, name, hash, preview, type, JSON.stringify(scopes), rate_limit, expiresAtTs]
    );

    await logEvent({ userId: req.platformUser.id, appId: app_id, eventType: 'api_key_created', ipAddress: req.ip, metadata: { name, type } });

    return created(res, {
      key: {
        id,
        key, // Shown ONCE only
        preview,
        name,
        type,
        scopes,
        rate_limit,
        expires_at: expiresAtTs,
        app_id,
        app_name: app.name,
        created_at: Math.floor(Date.now() / 1000),
      },
      warning: 'Store this key securely. It will not be shown again.',
    });
  }
);

// ── POST /keys/:keyId/rotate — rotate a key ─────────────────────────────
router.post('/:keyId/rotate', requirePlatformAuth, async (req, res) => {
  const keyRecord = await db.getOne(
    `SELECT k.*, a.owner_id FROM api_keys k JOIN apps a ON k.app_id = a.id WHERE k.id = ?`,
    [req.params.keyId]
  );
  if (!keyRecord) return notFound(res, 'API Key');
  if (keyRecord.owner_id !== req.platformUser.id && req.platformUser.role !== 'super_admin') {
    return forbidden(res, 'Not authorized');
  }

  const { key, preview, hash } = generateApiKey(keyRecord.type);
  await db.runQuery(
    'UPDATE api_keys SET key_hash = ?, key_preview = ?, last_used = NULL, request_count = 0 WHERE id = ?',
    [hash, preview, keyRecord.id]
  );

  await logEvent({ userId: req.platformUser.id, appId: keyRecord.app_id, eventType: 'api_key_rotated', ipAddress: req.ip, metadata: { keyId: keyRecord.id } });

  return success(res, {
    key, // New key, shown once
    preview,
    warning: 'Old key is now invalid. Store the new key securely.',
  });
});

// ── DELETE /keys/:keyId — revoke key ────────────────────────────────────
router.delete('/:keyId', requirePlatformAuth, async (req, res) => {
  const keyRecord = await db.getOne(
    `SELECT k.*, a.owner_id FROM api_keys k JOIN apps a ON k.app_id = a.id WHERE k.id = ?`,
    [req.params.keyId]
  );
  if (!keyRecord) return notFound(res, 'API Key');
  if (keyRecord.owner_id !== req.platformUser.id && req.platformUser.role !== 'super_admin') {
    return forbidden(res, 'Not authorized');
  }

  await db.runQuery("UPDATE api_keys SET status = 'revoked' WHERE id = ?", [keyRecord.id]);
  await logEvent({ userId: req.platformUser.id, appId: keyRecord.app_id, eventType: 'api_key_revoked', ipAddress: req.ip, metadata: { keyId: keyRecord.id } });

  return success(res, { message: 'API key revoked successfully' });
});

module.exports = router;
