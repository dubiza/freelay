ALTER TABLE aliases ADD COLUMN pixels_stripped_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE aliases ADD COLUMN links_cleaned_count INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS tracker_stats (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  emails_cleaned INTEGER NOT NULL DEFAULT 0,
  pixels_stripped INTEGER NOT NULL DEFAULT 0,
  params_stripped INTEGER NOT NULL DEFAULT 0,
  redirects_unwrapped INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT OR IGNORE INTO tracker_stats (id) VALUES (1);
