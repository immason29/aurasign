// src/utils/tokens.js
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { v4: uuidv4 } = require('uuid');
const bcrypt = require('bcryptjs');

const PREFIX = process.env.API_KEY_PREFIX || 'as';

// ── JWT ─────────────────────────────────────────────────────────────
function signAccessToken(payload) {
  return jwt.sign(payload, process.env.JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES_IN || '1h',
    issuer: 'vaultex',
    audience: payload.appId || 'platform',
  });
}

function signRefreshToken(payload) {
  return jwt.sign(payload, process.env.JWT_REFRESH_SECRET, {
    expiresIn: process.env.JWT_REFRESH_EXPIRES_IN || '30d',
    issuer: 'vaultex',
  });
}

function verifyAccessToken(token) {
  return jwt.verify(token, process.env.JWT_SECRET, { issuer: 'vaultex' });
}

function verifyRefreshToken(token) {
  return jwt.verify(token, process.env.JWT_REFRESH_SECRET, { issuer: 'vaultex' });
}

// ── API Keys ─────────────────────────────────────────────────────────
/**
 * Generate an API key. Returns the plaintext key (shown once) and its hash.
 * Format: vx_live_<32-hex> or vx_test_<32-hex>
 */
function generateApiKey(type = 'live') {
  const random = crypto.randomBytes(24).toString('hex');
  const key = `${PREFIX}_${type}_${random}`;
  const preview = `${key.slice(0, 20)}…`;
  const hash = crypto.createHash('sha256').update(key).digest('hex');
  return { key, preview, hash };
}

function hashApiKey(key) {
  return crypto.createHash('sha256').update(key).digest('hex');
}

// ── Misc ─────────────────────────────────────────────────────────────
function generateToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('hex');
}

function generateId() {
  return uuidv4();
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

module.exports = {
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
  generateApiKey,
  hashApiKey,
  generateToken,
  generateId,
  hashToken,
};
