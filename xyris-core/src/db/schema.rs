pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS key_metadata (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    format TEXT NOT NULL,
    bits INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    label TEXT
);

CREATE TABLE IF NOT EXISTS encrypted_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    size INTEGER NOT NULL,
    encrypted_at INTEGER NOT NULL,
    key_fingerprint TEXT NOT NULL,
    original_path TEXT,
    FOREIGN KEY (key_fingerprint) REFERENCES key_metadata(fingerprint)
);

CREATE TABLE IF NOT EXISTS operations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_type TEXT NOT NULL,
    source_path TEXT NOT NULL,
    dest_path TEXT NOT NULL,
    file_count INTEGER NOT NULL,
    bytes_processed INTEGER NOT NULL,
    status TEXT NOT NULL,
    error_message TEXT,
    started_at INTEGER NOT NULL,
    completed_at INTEGER
);

CREATE TABLE IF NOT EXISTS application_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_encrypted_files_key ON encrypted_files(key_fingerprint);
CREATE INDEX IF NOT EXISTS idx_operations_type ON operations(operation_type);
CREATE INDEX IF NOT EXISTS idx_operations_started ON operations(started_at);
";