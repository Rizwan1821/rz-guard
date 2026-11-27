CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    project TEXT NOT NULL,
    created TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_by_project ON scans(project,id DESC);
PRAGMA user_version=1;
