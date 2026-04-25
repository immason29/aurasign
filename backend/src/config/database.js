// src/config/database.js — AuraSign
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const logger = require('../utils/logger');

const DB_PATH = process.env.DB_PATH || './aurasign.db';

let db;

function getDb() {
  if (!db) {
    db = new sqlite3.Database(path.resolve(DB_PATH), (err) => {
      if (err) { logger.error('Failed to connect to database:', err); process.exit(1); }
      logger.info(`Connected to SQLite at ${DB_PATH}`);
    });
    db.run('PRAGMA journal_mode = WAL');
    db.run('PRAGMA foreign_keys = ON');
  }
  return db;
}

function runQuery(sql, params = []) {
  return new Promise((resolve, reject) => {
    getDb().run(sql, params, function(err) {
      if (err) return reject(err);
      resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
}

function getOne(sql, params = []) {
  return new Promise((resolve, reject) => {
    getDb().get(sql, params, (err, row) => {
      if (err) return reject(err);
      resolve(row || null);
    });
  });
}

function getAll(sql, params = []) {
  return new Promise((resolve, reject) => {
    getDb().all(sql, params, (err, rows) => {
      if (err) return reject(err);
      resolve(rows);
    });
  });
}

async function initSchema() {
  const statements = `
    CREATE TABLE IF NOT EXISTS platform_users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      first_name TEXT NOT NULL,
      last_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'developer' CHECK(role IN ('developer','super_admin')),
      is_verified INTEGER NOT NULL DEFAULT 0,
      verification_token TEXT,
      reset_token TEXT,
      reset_token_expires INTEGER,
      totp_secret TEXT,
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      login_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until INTEGER,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
      updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
    );

    CREATE TABLE IF NOT EXISTS apps (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL,
      name TEXT NOT NULL,
      slug TEXT UNIQUE NOT NULL,
      description TEXT,
      domain TEXT,
      logo_url TEXT,
      auth_methods TEXT NOT NULL DEFAULT '["email_password"]',
      require_email_verify INTEGER NOT NULL DEFAULT 1,
      require_2fa INTEGER NOT NULL DEFAULT 0,
      allow_public_signup INTEGER NOT NULL DEFAULT 1,
      allowed_domains TEXT,
      redirect_uris TEXT,
      webhook_url TEXT,
      custom_branding TEXT DEFAULT '{}',
      status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','deleted')),
      plan TEXT NOT NULL DEFAULT 'starter' CHECK(plan IN ('starter','pro','enterprise')),
      created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
      updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
      FOREIGN KEY (owner_id) REFERENCES platform_users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS app_users (
      id TEXT PRIMARY KEY,
      app_id TEXT NOT NULL,
      email TEXT NOT NULL,
      password_hash TEXT,
      first_name TEXT,
      last_name TEXT,
      role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin','viewer')),
      status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','pending')),
      is_verified INTEGER NOT NULL DEFAULT 0,
      verification_token TEXT,
      reset_token TEXT,
      reset_token_expires INTEGER,
      totp_secret TEXT,
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      login_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until INTEGER,
      metadata TEXT DEFAULT '{}',
      last_active INTEGER,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
      updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
      UNIQUE(app_id, email),
      FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      app_id TEXT NOT NULL,
      created_by TEXT NOT NULL,
      name TEXT NOT NULL,
      key_hash TEXT UNIQUE NOT NULL,
      key_preview TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'live' CHECK(type IN ('live','test')),
      scopes TEXT NOT NULL DEFAULT '["auth:*"]',
      rate_limit INTEGER NOT NULL DEFAULT 1000,
      status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
      last_used INTEGER,
      expires_at INTEGER,
      request_count INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
      FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS refresh_tokens (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      app_id TEXT NOT NULL,
      token_hash TEXT UNIQUE NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
    );

    CREATE TABLE IF NOT EXISTS auth_events (
      id TEXT PRIMARY KEY,
      app_id TEXT,
      user_id TEXT,
      actor_id TEXT,
      event_type TEXT NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      metadata TEXT DEFAULT '{}',
      status TEXT NOT NULL DEFAULT 'success' CHECK(status IN ('success','failure','warning')),
      created_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
    );

    CREATE TABLE IF NOT EXISTS admin_grants (
      id TEXT PRIMARY KEY,
      app_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      granted_by TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'app_admin' CHECK(role IN ('app_admin','viewer','billing')),
      created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
      UNIQUE(app_id, user_id),
      FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS plan_grants (
      id TEXT PRIMARY KEY,
      app_id TEXT NOT NULL UNIQUE,
      plan TEXT NOT NULL DEFAULT 'pro' CHECK(plan IN ('pro','enterprise')),
      granted_by TEXT NOT NULL,
      note TEXT,
      created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
      FOREIGN KEY (app_id) REFERENCES apps(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_app_users_app ON app_users(app_id);
    CREATE INDEX IF NOT EXISTS idx_app_users_email ON app_users(app_id, email);
    CREATE INDEX IF NOT EXISTS idx_api_keys_app ON api_keys(app_id);
    CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
    CREATE INDEX IF NOT EXISTS idx_refresh_tokens_hash ON refresh_tokens(token_hash);
    CREATE INDEX IF NOT EXISTS idx_auth_events_app ON auth_events(app_id);
    CREATE INDEX IF NOT EXISTS idx_auth_events_user ON auth_events(user_id);
    CREATE INDEX IF NOT EXISTS idx_auth_events_type ON auth_events(event_type);
    CREATE INDEX IF NOT EXISTS idx_apps_slug ON apps(slug);
  `.split(';').filter(s => s.trim());

  for (const stmt of statements) {
    if (stmt.trim()) await runQuery(stmt);
  }

  // Add new columns to existing tables (safe migrations)
  const migrations = [
    "ALTER TABLE apps ADD COLUMN allow_public_signup INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE apps ADD COLUMN custom_branding TEXT DEFAULT '{}'",
    "ALTER TABLE platform_users ADD COLUMN plan TEXT NOT NULL DEFAULT 'free'",
  ];
  for (const m of migrations) {
    try { await runQuery(m); } catch (_) { /* column already exists */ }
  }

  logger.info('Database schema initialized');
}

module.exports = { getDb, runQuery, getOne, getAll, initSchema };
