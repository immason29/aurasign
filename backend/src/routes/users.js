// src/routes/users.js — App user management
const router = require('express').Router();
const { body, query } = require('express-validator');
const { requireApiKey, requireScope } = require('../middleware/auth');
const { success, notFound, error, forbidden } = require('../utils/response');
const { logEvent } = require('../utils/audit');
const { generateId } = require('../utils/tokens');
const validate = require('../middleware/validate');
const db = require('../config/database');

router.use(requireApiKey);

// ── GET /users ─────────────────────────────────────────────────────────
router.get('/', requireScope('users:read'), async (req, res) => {
  const { limit = 25, offset = 0, status, role, search } = req.query;
  const lim = Math.min(parseInt(limit), 100);
  const off = parseInt(offset);

  let where = ['app_id = ?'];
  let params = [req.appId];

  if (status) { where.push('status = ?'); params.push(status); }
  if (role) { where.push('role = ?'); params.push(role); }
  if (search) { where.push('(email LIKE ? OR first_name LIKE ? OR last_name LIKE ?)'); params.push(`%${search}%`, `%${search}%`, `%${search}%`); }

  const whereStr = where.join(' AND ');

  const [users, total] = await Promise.all([
    db.getAll(
      `SELECT id, email, first_name, last_name, role, status, is_verified, last_active, created_at, metadata
       FROM app_users WHERE ${whereStr} ORDER BY created_at DESC LIMIT ? OFFSET ?`,
      [...params, lim, off]
    ),
    db.getOne(`SELECT COUNT(*) as c FROM app_users WHERE ${whereStr}`, params),
  ]);

  return success(res, {
    users: users.map(u => ({ ...u, is_verified: !!u.is_verified, metadata: JSON.parse(u.metadata || '{}') })),
    total: total.c,
    limit: lim,
    offset: off,
  });
});

// ── GET /users/:userId ─────────────────────────────────────────────────
router.get('/:userId', requireScope('users:read'), async (req, res) => {
  const user = await db.getOne(
    'SELECT id, email, first_name, last_name, role, status, is_verified, last_active, created_at, metadata FROM app_users WHERE id = ? AND app_id = ?',
    [req.params.userId, req.appId]
  );
  if (!user) return notFound(res, 'User');
  return success(res, { user: { ...user, is_verified: !!user.is_verified, metadata: JSON.parse(user.metadata || '{}') } });
});

// ── PATCH /users/:userId ───────────────────────────────────────────────
router.patch('/:userId',
  requireScope('users:write'),
  [
    body('role').optional().isIn(['user', 'admin', 'viewer']),
    body('status').optional().isIn(['active', 'suspended', 'pending']),
    body('first_name').optional().trim().isLength({ max: 50 }),
    body('last_name').optional().trim().isLength({ max: 50 }),
    body('metadata').optional().isObject(),
  ],
  validate,
  async (req, res) => {
    const user = await db.getOne('SELECT * FROM app_users WHERE id = ? AND app_id = ?', [req.params.userId, req.appId]);
    if (!user) return notFound(res, 'User');

    const fields = ['role', 'status', 'first_name', 'last_name'];
    const updates = [];
    const values = [];

    for (const f of fields) {
      if (req.body[f] !== undefined) { updates.push(`${f} = ?`); values.push(req.body[f]); }
    }
    if (req.body.metadata !== undefined) {
      updates.push('metadata = ?');
      values.push(JSON.stringify(req.body.metadata));
    }

    if (updates.length === 0) return error(res, 'No fields to update');
    updates.push('updated_at = ?');
    values.push(Math.floor(Date.now() / 1000));
    values.push(user.id, req.appId);

    await db.runQuery(`UPDATE app_users SET ${updates.join(', ')} WHERE id = ? AND app_id = ?`, values);
    await logEvent({ appId: req.appId, userId: user.id, eventType: 'user_updated', ipAddress: req.ip, metadata: req.body });

    const updated = await db.getOne('SELECT id, email, first_name, last_name, role, status, is_verified, metadata FROM app_users WHERE id = ?', [user.id]);
    return success(res, { user: { ...updated, is_verified: !!updated.is_verified, metadata: JSON.parse(updated.metadata || '{}') } });
  }
);

// ── DELETE /users/:userId ──────────────────────────────────────────────
router.delete('/:userId', requireScope('users:write'), async (req, res) => {
  const user = await db.getOne('SELECT id FROM app_users WHERE id = ? AND app_id = ?', [req.params.userId, req.appId]);
  if (!user) return notFound(res, 'User');

  await db.runQuery('DELETE FROM app_users WHERE id = ? AND app_id = ?', [req.params.userId, req.appId]);
  await db.runQuery('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND app_id = ?', [req.params.userId, req.appId]);
  await logEvent({ appId: req.appId, userId: user.id, eventType: 'user_deleted', ipAddress: req.ip });

  return success(res, { message: 'User deleted' });
});

// ── POST /users/:userId/suspend ────────────────────────────────────────
router.post('/:userId/suspend', requireScope('users:write'), async (req, res) => {
  const user = await db.getOne('SELECT id FROM app_users WHERE id = ? AND app_id = ?', [req.params.userId, req.appId]);
  if (!user) return notFound(res, 'User');
  await db.runQuery("UPDATE app_users SET status = 'suspended' WHERE id = ?", [user.id]);
  await db.runQuery('UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ? AND app_id = ?', [user.id, req.appId]);
  await logEvent({ appId: req.appId, userId: user.id, eventType: 'user_suspended', ipAddress: req.ip });
  return success(res, { message: 'User suspended and sessions revoked' });
});

// ── POST /users/:userId/reinstate ──────────────────────────────────────
router.post('/:userId/reinstate', requireScope('users:write'), async (req, res) => {
  const user = await db.getOne('SELECT id FROM app_users WHERE id = ? AND app_id = ?', [req.params.userId, req.appId]);
  if (!user) return notFound(res, 'User');
  await db.runQuery("UPDATE app_users SET status = 'active', login_attempts = 0, locked_until = NULL WHERE id = ?", [user.id]);
  await logEvent({ appId: req.appId, userId: user.id, eventType: 'user_reinstated', ipAddress: req.ip });
  return success(res, { message: 'User reinstated' });
});

module.exports = router;
