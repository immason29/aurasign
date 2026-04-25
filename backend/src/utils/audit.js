// src/utils/audit.js
const { runQuery, generateId } = require('./tokens');
const { generateId: genId } = require('./tokens');
const db = require('../config/database');

async function logEvent({ appId, userId, actorId, eventType, ipAddress, userAgent, metadata = {}, status = 'success' }) {
  try {
    await db.runQuery(
      `INSERT INTO auth_events (id, app_id, user_id, actor_id, event_type, ip_address, user_agent, metadata, status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [genId(), appId || null, userId || null, actorId || null, eventType, ipAddress || null, userAgent || null, JSON.stringify(metadata), status]
    );
  } catch (err) {
    // Never let audit logging crash the app
    console.error('Audit log error:', err.message);
  }
}

module.exports = { logEvent };
