use crate::db::schema::SCHEMA;
use crate::error::{Result, XyrisError};
use crate::crypto::keys::PrivateKey;
use pkcs8::EncodePrivateKey;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Database {
    conn: Mutex<Connection>,
}

impl Database {
    pub fn new(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    pub fn store_key_metadata(&self, fingerprint: &str, format: &str, bits: u32, label: Option<&str>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO key_metadata (fingerprint, format, bits, created_at, label) VALUES (?, ?, ?, ?, ?)",
            params![fingerprint, format, bits as i64, Self::now(), label],
        )?;
        Ok(())
    }

    pub fn get_key_metadata(&self, fingerprint: &str) -> Result<Option<KeyMetadata>> {
        let conn = self.conn.lock().unwrap();
        let row = conn.query_row(
            "SELECT fingerprint, format, bits, created_at, label FROM key_metadata WHERE fingerprint = ?",
            params![fingerprint],
            |row| Ok(KeyMetadata {
                fingerprint: row.get(0)?,
                format: row.get(1)?,
                bits: row.get(2)?,
                created_at: row.get(3)?,
                label: row.get(4)?,
            }),
        ).optional()?;
        Ok(row)
    }

    pub fn record_encrypted_file(
        &self,
        path: &str,
        size: u64,
        key_fingerprint: &str,
        original_path: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO encrypted_files (path, size, encrypted_at, key_fingerprint, original_path) VALUES (?, ?, ?, ?, ?)",
            params![path, size as i64, Self::now(), key_fingerprint, original_path],
        )?;
        Ok(())
    }

    pub fn get_encrypted_file(&self, path: &str) -> Result<Option<EncryptedFileRecord>> {
        let conn = self.conn.lock().unwrap();
        let row = conn.query_row(
            "SELECT path, size, encrypted_at, key_fingerprint, original_path FROM encrypted_files WHERE path = ?",
            params![path],
            |row| Ok(EncryptedFileRecord {
                path: row.get(0)?,
                size: row.get(1)?,
                encrypted_at: row.get(2)?,
                key_fingerprint: row.get(3)?,
                original_path: row.get(4)?,
            }),
        ).optional()?;
        Ok(row)
    }

    pub fn record_operation(&self, op: &OperationRecord) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO operations (operation_type, source_path, dest_path, file_count, bytes_processed, status, error_message, started_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                op.operation_type,
                op.source_path,
                op.dest_path,
                op.file_count as i64,
                op.bytes_processed as i64,
                op.status,
                op.error_message,
                op.started_at,
                op.completed_at,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_operation(&self, id: i64, status: &str, error_message: Option<&str>, completed_at: Option<i64>) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE operations SET status = ?, error_message = ?, completed_at = ? WHERE id = ?",
            params![status, error_message, completed_at, id],
        )?;
        Ok(())
    }

    pub fn get_recent_operations(&self, limit: usize) -> Result<Vec<OperationRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, operation_type, source_path, dest_path, file_count, bytes_processed, status, error_message, started_at, completed_at FROM operations ORDER BY started_at DESC LIMIT ?"
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| Ok(OperationRecord {
            id: Some(row.get(0)?),
            operation_type: row.get(1)?,
            source_path: row.get(2)?,
            dest_path: row.get(3)?,
            file_count: row.get(4)?,
            bytes_processed: row.get(5)?,
            status: row.get(6)?,
            error_message: row.get(7)?,
            started_at: row.get(8)?,
            completed_at: row.get(9)?,
        }))?;

        let mut ops = Vec::new();
        for row in rows {
            ops.push(row?);
        }
        Ok(ops)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO application_settings (key, value) VALUES (?, ?)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let row = conn.query_row(
            "SELECT value FROM application_settings WHERE key = ?",
            params![key],
            |row| row.get(0),
        ).optional()?;
        Ok(row)
    }
}

#[derive(Debug, Clone)]
pub struct KeyMetadata {
    pub fingerprint: String,
    pub format: String,
    pub bits: i64,
    pub created_at: i64,
    pub label: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EncryptedFileRecord {
    pub path: String,
    pub size: i64,
    pub encrypted_at: i64,
    pub key_fingerprint: String,
    pub original_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OperationRecord {
    pub id: Option<i64>,
    pub operation_type: String,
    pub source_path: String,
    pub dest_path: String,
    pub file_count: i64,
    pub bytes_processed: i64,
    pub status: String,
    pub error_message: Option<String>,
    pub started_at: i64,
    pub completed_at: Option<i64>,
}

pub fn compute_fingerprint(key: &PrivateKey) -> String {
    use sha2::{Digest, Sha256};
    let der = key.inner().to_pkcs8_der().expect("Failed to serialize key");
    let hash = Sha256::digest(der.as_bytes());
    hex::encode(&hash[..16])
}