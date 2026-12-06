PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS aliases (
  id TEXT PRIMARY KEY,
  local_part TEXT NOT NULL COLLATE NOCASE,
  domain TEXT NOT NULL COLLATE NOCASE,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  note TEXT NOT NULL DEFAULT '',
  source_hostname TEXT NOT NULL DEFAULT '',
  inbound_count INTEGER NOT NULL DEFAULT 0,
  outbound_count INTEGER NOT NULL DEFAULT 0,
  last_used_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CHECK (lower(local_part) NOT LIKE 'ra\_%' ESCAPE '\')
);

CREATE INDEX IF NOT EXISTS idx_aliases_created_at
  ON aliases(created_at DESC);

CREATE TABLE IF NOT EXISTS reverse_aliases (
  id TEXT PRIMARY KEY,
  token TEXT NOT NULL UNIQUE COLLATE NOCASE,
  alias_id TEXT NOT NULL REFERENCES aliases(id) ON DELETE CASCADE,
  recipient_email TEXT NOT NULL COLLATE NOCASE,
  recipient_name TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  last_used_at TEXT,
  UNIQUE(alias_id, recipient_email)
);

CREATE INDEX IF NOT EXISTS idx_reverse_aliases_alias_activity
  ON reverse_aliases(alias_id, last_used_at DESC, created_at DESC);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS catch_all_rules (
  id TEXT PRIMARY KEY,
  pattern TEXT NOT NULL UNIQUE COLLATE NOCASE,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  note TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CHECK (lower(pattern) NOT LIKE 'ra\_%' ESCAPE '\')
);

CREATE TABLE IF NOT EXISTS blocked_local_parts (
  local_part TEXT PRIMARY KEY COLLATE NOCASE,
  blocked_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
