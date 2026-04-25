// src/routes/apps.js
const router = require('express').Router();
const { body, param, query } = require('express-validator');
const { requirePlatformAuth, requireSuperAdmin } = require('../middleware/auth');
const { success, created, error, notFound, forbidden } = require('../utils/response');
const { logEvent } = require('../utils/audit');
const { generateId } = require('../utils/tokens');
const validate = require('../middleware/validate');
const db = require('../config/database');

function slugify(name) {
  return name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
}

// ── GET /apps — list platform user's apps ──────────────────────────────
router.get('/', requirePlatformAuth, async (req, res) => {
  const apps = await db.getAll(
    `SELECT a.*,
      (SELECT COUNT(*) FROM app_users WHERE app_id = a.id) as user_count,
      (SELECT COUNT(*) FROM api_keys WHERE app_id = a.id AND status = 'active') as key_count
     FROM apps a
     WHERE a.owner_id = ? AND a.status != 'deleted'
     ORDER BY a.created_at DESC`,
    [req.platformUser.id]
  );
  return success(res, {
    apps: apps.map(app => ({
      ...app,
      auth_methods: JSON.parse(app.auth_methods || '[]'),
      allowed_domains: app.allowed_domains ? JSON.parse(app.allowed_domains) : null,
      redirect_uris: app.redirect_uris ? JSON.parse(app.redirect_uris) : null,
    }))
  });
});

// ── POST /apps — create app ─────────────────────────────────────────────
router.post('/',
  requirePlatformAuth,
  [
    body('name').trim().isLength({ min: 2, max: 80 }),
    body('description').optional().trim().isLength({ max: 500 }),
    body('domain').optional().isURL(),
    body('auth_methods').optional().isArray(),
    body('redirect_uris').optional().isArray(),
    body('allowed_domains').optional().isArray(),
  ],
  validate,
  async (req, res) => {
    const { name, description, domain, auth_methods, redirect_uris, allowed_domains, webhook_url } = req.body;
    const ownerId = req.platformUser.id;

    let slug = slugify(name);
    const existing = await db.getOne('SELECT id FROM apps WHERE slug = ?', [slug]);
    if (existing) slug = slug + '-' + Math.random().toString(36).slice(2, 6);

    const id = generateId();
    await db.runQuery(
      `INSERT INTO apps (id, owner_id, name, slug, description, domain, auth_methods, redirect_uris, allowed_domains, webhook_url)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id, ownerId, name, slug,
        description || null,
        domain || null,
        JSON.stringify(auth_methods || ['email_password']),
        redirect_uris ? JSON.stringify(redirect_uris) : null,
        allowed_domains ? JSON.stringify(allowed_domains) : null,
        webhook_url || null,
      ]
    );

    await logEvent({ userId: ownerId, appId: id, eventType: 'app_created', ipAddress: req.ip, metadata: { name } });

    const app = await db.getOne('SELECT * FROM apps WHERE id = ?', [id]);
    return created(res, { app: { ...app, auth_methods: JSON.parse(app.auth_methods) } });
  }
);

// ── GET /apps/:appId ────────────────────────────────────────────────────
router.get('/:appId', requirePlatformAuth, async (req, res) => {
  const app = await db.getOne(
    `SELECT a.*,
      (SELECT COUNT(*) FROM app_users WHERE app_id = a.id) as user_count,
      (SELECT COUNT(*) FROM api_keys WHERE app_id = a.id AND status = 'active') as key_count,
      (SELECT COUNT(*) FROM auth_events WHERE app_id = a.id) as event_count
     FROM apps a WHERE a.id = ? AND a.status != 'deleted'`,
    [req.params.appId]
  );
  if (!app) return notFound(res, 'App');
  if (app.owner_id !== req.platformUser.id && req.platformUser.role !== 'super_admin') {
    return forbidden(res, 'Not authorized');
  }

  return success(res, {
    app: {
      ...app,
      auth_methods: JSON.parse(app.auth_methods || '[]'),
      allowed_domains: app.allowed_domains ? JSON.parse(app.allowed_domains) : null,
      redirect_uris: app.redirect_uris ? JSON.parse(app.redirect_uris) : null,
    }
  });
});

// ── PATCH /apps/:appId — update app ─────────────────────────────────────
router.patch('/:appId',
  requirePlatformAuth,
  [body('name').optional().trim().isLength({ min: 2, max: 80 })],
  validate,
  async (req, res) => {
    const app = await db.getOne('SELECT * FROM apps WHERE id = ? AND status != ?', [req.params.appId, 'deleted']);
    if (!app) return notFound(res, 'App');
    if (app.owner_id !== req.platformUser.id && req.platformUser.role !== 'super_admin') {
      return forbidden(res, 'Not authorized');
    }

    const fields = ['name', 'description', 'domain', 'webhook_url', 'require_email_verify', 'require_2fa'];
    const jsonFields = ['auth_methods', 'redirect_uris', 'allowed_domains'];

    const updates = [];
    const values = [];

    for (const f of fields) {
      if (req.body[f] !== undefined) {
        updates.push(`${f} = ?`);
        values.push(req.body[f]);
      }
    }
    for (const f of jsonFields) {
      if (req.body[f] !== undefined) {
        updates.push(`${f} = ?`);
        values.push(JSON.stringify(req.body[f]));
      }
    }

    if (updates.length === 0) return error(res, 'No fields to update');

    updates.push('updated_at = ?');
    values.push(Math.floor(Date.now() / 1000));
    values.push(app.id);

    await db.runQuery(`UPDATE apps SET ${updates.join(', ')} WHERE id = ?`, values);
    await logEvent({ userId: req.platformUser.id, appId: app.id, eventType: 'app_updated', ipAddress: req.ip });

    const updated = await db.getOne('SELECT * FROM apps WHERE id = ?', [app.id]);
    return success(res, { app: { ...updated, auth_methods: JSON.parse(updated.auth_methods) } });
  }
);

// ── DELETE /apps/:appId ─────────────────────────────────────────────────
router.delete('/:appId', requirePlatformAuth, async (req, res) => {
  const app = await db.getOne('SELECT * FROM apps WHERE id = ?', [req.params.appId]);
  if (!app) return notFound(res, 'App');
  if (app.owner_id !== req.platformUser.id && req.platformUser.role !== 'super_admin') {
    return forbidden(res, 'Not authorized');
  }

  await db.runQuery("UPDATE apps SET status = 'deleted' WHERE id = ?", [app.id]);
  await logEvent({ userId: req.platformUser.id, appId: app.id, eventType: 'app_deleted', ipAddress: req.ip, metadata: { name: app.name } });

  return success(res, { message: 'App deleted successfully' });
});

// ── GET /apps/:appId/stats ──────────────────────────────────────────────
router.get('/:appId/stats', requirePlatformAuth, async (req, res) => {
  const { appId } = req.params;
  const app = await db.getOne('SELECT * FROM apps WHERE id = ?', [appId]);
  if (!app) return notFound(res, 'App');
  if (app.owner_id !== req.platformUser.id && req.platformUser.role !== 'super_admin') {
    return forbidden(res, 'Not authorized');
  }

  const since30d = Math.floor(Date.now() / 1000) - 30 * 24 * 60 * 60;

  const [userCount, keyCount, eventCount, events30d, recentEvents] = await Promise.all([
    db.getOne('SELECT COUNT(*) as c FROM app_users WHERE app_id = ?', [appId]),
    db.getOne("SELECT COUNT(*) as c FROM api_keys WHERE app_id = ? AND status = 'active'", [appId]),
    db.getOne('SELECT COUNT(*) as c FROM auth_events WHERE app_id = ?', [appId]),
    db.getOne('SELECT COUNT(*) as c FROM auth_events WHERE app_id = ? AND created_at > ?', [appId, since30d]),
    db.getAll(
      'SELECT event_type, status, ip_address, created_at FROM auth_events WHERE app_id = ? ORDER BY created_at DESC LIMIT 20',
      [appId]
    ),
  ]);

  return success(res, {
    users: userCount.c,
    active_keys: keyCount.c,
    total_events: eventCount.c,
    events_30d: events30d.c,
    recent_events: recentEvents,
  });
});

module.exports = router;

// ── GET /apps/slug/:slug — lookup app by slug (for auth portal) ──────────
router.get('/by-slug/:slug', async (req, res) => {
  const app = await db.getOne(
    `SELECT id, name, slug, description, domain, logo_url, allow_public_signup, require_email_verify,
     auth_methods, custom_branding, status, plan FROM apps WHERE slug = ? AND status = 'active'`,
    [req.params.slug]
  );
  if (!app) return notFound(res, 'App');
  return success(res, {
    app: {
      ...app,
      auth_methods: JSON.parse(app.auth_methods || '[]'),
      custom_branding: JSON.parse(app.custom_branding || '{}'),
    }
  });
});
