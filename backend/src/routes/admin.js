// src/routes/admin.js — AuraSign
const router = require('express').Router();
const { body } = require('express-validator');
const { requirePlatformAuth, requireSuperAdmin } = require('../middleware/auth');
const { success, created, notFound, error, forbidden } = require('../utils/response');
const { logEvent } = require('../utils/audit');
const { generateId, generateToken, hashToken } = require('../utils/tokens');
const { sendAdminInviteEmail } = require('../utils/email');
const validate = require('../middleware/validate');
const db = require('../config/database');

const BASE_URL = () => process.env.BASE_URL || 'http://localhost:3000';

// ── Super Admin Routes ─────────────────────────────────────────────────

router.get('/platform/stats', requirePlatformAuth, requireSuperAdmin, async (req, res) => {
  const [platformUsers, apps, appUsers, apiKeys, events] = await Promise.all([
    db.getOne('SELECT COUNT(*) as c FROM platform_users'),
    db.getOne("SELECT COUNT(*) as c FROM apps WHERE status != 'deleted'"),
    db.getOne('SELECT COUNT(*) as c FROM app_users'),
    db.getOne("SELECT COUNT(*) as c FROM api_keys WHERE status = 'active'"),
    db.getOne('SELECT COUNT(*) as c FROM auth_events'),
  ]);
  const since24h = Math.floor(Date.now() / 1000) - 86400;
  const events24h = await db.getOne('SELECT COUNT(*) as c FROM auth_events WHERE created_at > ?', [since24h]);
  const proApps = await db.getOne("SELECT COUNT(*) as c FROM apps WHERE plan = 'pro'");
  const enterpriseApps = await db.getOne("SELECT COUNT(*) as c FROM apps WHERE plan = 'enterprise'");

  return success(res, {
    platform_users: platformUsers.c,
    apps: apps.c,
    app_users: appUsers.c,
    active_api_keys: apiKeys.c,
    total_events: events.c,
    events_24h: events24h.c,
    pro_apps: proApps.c,
    enterprise_apps: enterpriseApps.c,
  });
});

router.get('/platform/users', requirePlatformAuth, requireSuperAdmin, async (req, res) => {
  const { limit = 50, offset = 0, search } = req.query;
  let where = []; let params = [];
  if (search) {
    where.push('(email LIKE ? OR first_name LIKE ? OR last_name LIKE ?)');
    params.push(`%${search}%`, `%${search}%`, `%${search}%`);
  }
  const whereStr = where.length ? 'WHERE ' + where.join(' AND ') : '';
  const users = await db.getAll(
    `SELECT id, email, first_name, last_name, role, is_verified, created_at,
     (SELECT COUNT(*) FROM apps WHERE owner_id = platform_users.id) as app_count
     FROM platform_users ${whereStr} ORDER BY created_at DESC LIMIT ? OFFSET ?`,
    [...params, parseInt(limit), parseInt(offset)]
  );
  const total = await db.getOne(`SELECT COUNT(*) as c FROM platform_users ${whereStr}`, params);
  return success(res, { users: users.map(u => ({ ...u, is_verified: !!u.is_verified })), total: total.c });
});

router.get('/platform/apps', requirePlatformAuth, requireSuperAdmin, async (req, res) => {
  const apps = await db.getAll(
    `SELECT a.*, p.email as owner_email, p.first_name as owner_first, p.last_name as owner_last,
      (SELECT COUNT(*) FROM app_users WHERE app_id = a.id) as user_count,
      (SELECT COUNT(*) FROM api_keys WHERE app_id = a.id AND status = 'active') as key_count,
      (SELECT COUNT(*) FROM auth_events WHERE app_id = a.id) as event_count
     FROM apps a JOIN platform_users p ON a.owner_id = p.id
     WHERE a.status != 'deleted' ORDER BY a.created_at DESC`
  );
  return success(res, { apps });
});

router.patch('/platform/apps/:appId', requirePlatformAuth, requireSuperAdmin,
  [body('status').optional().isIn(['active', 'suspended']),
   body('plan').optional().isIn(['starter', 'pro', 'enterprise'])],
  validate,
  async (req, res) => {
    const app = await db.getOne('SELECT * FROM apps WHERE id = ?', [req.params.appId]);
    if (!app) return notFound(res, 'App');

    const updates = []; const values = [];
    if (req.body.status) { updates.push('status = ?'); values.push(req.body.status); }
    if (req.body.plan) { updates.push('plan = ?'); values.push(req.body.plan); }
    if (updates.length === 0) return error(res, 'Nothing to update');
    values.push(app.id);

    await db.runQuery(`UPDATE apps SET ${updates.join(', ')} WHERE id = ?`, values);
    await logEvent({ actorId: req.platformUser.id, appId: app.id, eventType: `admin_app_updated`, ipAddress: req.ip, metadata: req.body });
    return success(res, { message: 'App updated' });
  }
);

router.get('/platform/audit-log', requirePlatformAuth, requireSuperAdmin, async (req, res) => {
  const { limit = 50, offset = 0, event_type, status } = req.query;
  let where = []; let params = [];
  if (event_type) { where.push('e.event_type = ?'); params.push(event_type); }
  if (status) { where.push('e.status = ?'); params.push(status); }
  const whereStr = where.length ? 'WHERE ' + where.join(' AND ') : '';

  const events = await db.getAll(
    `SELECT e.*, a.name as app_name FROM auth_events e LEFT JOIN apps a ON e.app_id = a.id
     ${whereStr} ORDER BY e.created_at DESC LIMIT ? OFFSET ?`,
    [...params, parseInt(limit), parseInt(offset)]
  );
  const total = await db.getOne(`SELECT COUNT(*) as c FROM auth_events e ${whereStr}`, params);
  return success(res, { events: events.map(e => ({ ...e, metadata: JSON.parse(e.metadata || '{}') })), total: total.c });
});

// ── Plan Grant Management (super_admin) ────────────────────────────────

// Grant premium plan to an app
router.post('/platform/plans/grant', requirePlatformAuth, requireSuperAdmin,
  [
    body('app_id').notEmpty(),
    body('plan').isIn(['pro', 'enterprise']),
    body('note').optional().trim().isLength({ max: 500 }),
  ],
  validate,
  async (req, res) => {
    const { app_id, plan, note } = req.body;
    const app = await db.getOne('SELECT * FROM apps WHERE id = ?', [app_id]);
    if (!app) return notFound(res, 'App');

    // Update app plan
    await db.runQuery('UPDATE apps SET plan = ? WHERE id = ?', [plan, app_id]);

    // Upsert plan_grants record
    const existing = await db.getOne('SELECT id FROM plan_grants WHERE app_id = ?', [app_id]);
    if (existing) {
      await db.runQuery('UPDATE plan_grants SET plan = ?, granted_by = ?, note = ? WHERE app_id = ?',
        [plan, req.platformUser.id, note || null, app_id]);
    } else {
      await db.runQuery(
        'INSERT INTO plan_grants (id, app_id, plan, granted_by, note) VALUES (?, ?, ?, ?, ?)',
        [generateId(), app_id, plan, req.platformUser.id, note || null]
      );
    }

    await logEvent({ actorId: req.platformUser.id, appId: app_id, eventType: 'plan_granted', ipAddress: req.ip, metadata: { plan, app_name: app.name } });
    return success(res, { message: `${plan} plan granted to ${app.name}` });
  }
);

// Revoke premium plan (revert to starter)
router.delete('/platform/plans/grant/:appId', requirePlatformAuth, requireSuperAdmin, async (req, res) => {
  const app = await db.getOne('SELECT * FROM apps WHERE id = ?', [req.params.appId]);
  if (!app) return notFound(res, 'App');

  await db.runQuery("UPDATE apps SET plan = 'starter' WHERE id = ?", [app.id]);
  await db.runQuery('DELETE FROM plan_grants WHERE app_id = ?', [app.id]);
  await logEvent({ actorId: req.platformUser.id, appId: app.id, eventType: 'plan_revoked', ipAddress: req.ip });
  return success(res, { message: 'Plan reverted to starter' });
});

// List all plan grants
router.get('/platform/plans/grants', requirePlatformAuth, requireSuperAdmin, async (req, res) => {
  const grants = await db.getAll(
    `SELECT pg.*, a.name as app_name, a.slug, p.email as granted_by_email
     FROM plan_grants pg JOIN apps a ON pg.app_id = a.id JOIN platform_users p ON pg.granted_by = p.id
     ORDER BY pg.created_at DESC`
  );
  return success(res, { grants });
});

// ── App Admin Grants ───────────────────────────────────────────────────

router.post('/apps/:appId/admins',
  requirePlatformAuth,
  [body('email').isEmail().normalizeEmail(), body('role').optional().isIn(['app_admin', 'viewer', 'billing'])],
  validate,
  async (req, res) => {
    const { appId } = req.params;
    const { email, role = 'app_admin' } = req.body;

    const app = await db.getOne('SELECT * FROM apps WHERE id = ?', [appId]);
    if (!app) return notFound(res, 'App');
    if (app.owner_id !== req.platformUser.id && req.platformUser.role !== 'super_admin') {
      return forbidden(res, 'Not authorized');
    }

    const targetUser = await db.getOne('SELECT * FROM platform_users WHERE email = ?', [email]);
    if (targetUser) {
      const existing = await db.getOne('SELECT id FROM admin_grants WHERE app_id = ? AND user_id = ?', [appId, targetUser.id]);
      if (existing) {
        await db.runQuery('UPDATE admin_grants SET role = ? WHERE id = ?', [role, existing.id]);
      } else {
        await db.runQuery(
          'INSERT INTO admin_grants (id, app_id, user_id, granted_by, role) VALUES (?, ?, ?, ?, ?)',
          [generateId(), appId, targetUser.id, req.platformUser.id, role]
        );
      }
    }

    const token = generateToken();
    await sendAdminInviteEmail(email, app.name, `${req.platformUser.first_name} ${req.platformUser.last_name}`, token, BASE_URL());
    await logEvent({ actorId: req.platformUser.id, appId, eventType: 'admin_granted', ipAddress: req.ip, metadata: { email, role } });

    return created(res, { message: `Admin invite sent to ${email}` });
  }
);

router.get('/apps/:appId/admins', requirePlatformAuth, async (req, res) => {
  const app = await db.getOne('SELECT * FROM apps WHERE id = ?', [req.params.appId]);
  if (!app) return notFound(res, 'App');
  if (app.owner_id !== req.platformUser.id && req.platformUser.role !== 'super_admin') {
    return forbidden(res, 'Not authorized');
  }
  const admins = await db.getAll(
    `SELECT ag.*, p.email, p.first_name, p.last_name FROM admin_grants ag
     JOIN platform_users p ON ag.user_id = p.id WHERE ag.app_id = ?`,
    [req.params.appId]
  );
  return success(res, { admins });
});

router.delete('/apps/:appId/admins/:userId', requirePlatformAuth, async (req, res) => {
  const app = await db.getOne('SELECT * FROM apps WHERE id = ?', [req.params.appId]);
  if (!app) return notFound(res, 'App');
  if (app.owner_id !== req.platformUser.id && req.platformUser.role !== 'super_admin') {
    return forbidden(res, 'Not authorized');
  }
  await db.runQuery('DELETE FROM admin_grants WHERE app_id = ? AND user_id = ?', [req.params.appId, req.params.userId]);
  await logEvent({ actorId: req.platformUser.id, appId: req.params.appId, eventType: 'admin_revoked', ipAddress: req.ip });
  return success(res, { message: 'Admin access revoked' });
});

module.exports = router;
