use anyhow::{Context, Result, anyhow, bail};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroize;

use crate::crypto::{Cipher, Key, is_encrypted};

const NOTION_API_KEY_ID: &str = "notion-api-key";
const ENCRYPTION_MARKER: &str = "encryption";
const ENCRYPTION_VERSION: &str = "v1";
const STDOUT_FALLBACK_ENV: &str = "QUANTUMDATA_ALLOW_STDOUT_SECRET";

pub const CLIPBOARD_CLEAR_SECONDS: u64 = 45;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOutcome {
    Clipboard,
    Stdout,
}

#[derive(Debug, Clone)]
pub struct SecretItem {
    pub id: String,
    pub title: String,
}

/// Snapshot of the local store's state, used for the startup diagnostic
/// banner. It answers the two questions that make "no secret found" easy to
/// diagnose: how many secrets the store holds, and whether the Notion token
/// and master key are in place.
#[derive(Debug, Clone)]
pub struct StoreHealth {
    pub secret_count: usize,
    pub encrypted: bool,
    pub has_notion_key: bool,
    pub key_mismatch: bool,
}

pub struct Database {
    connection: Connection,
    cipher: Option<Cipher>,
    key: Option<Key>,
    path: PathBuf,
}

impl Database {
    #[cfg(test)]
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_inner(path, None)
    }

    pub fn open_with_key(path: &Path, key: Key) -> Result<Self> {
        Self::open_inner(path, Some(key))
    }

    pub fn open_with_optional_key(path: &Path, key: Option<Key>) -> Result<Self> {
        Self::open_inner(path, key)
    }

    fn open_inner(path: &Path, key: Option<Key>) -> Result<Self> {
        ensure_private_file(path);
        let connection = Connection::open(path)
            .with_context(|| format!("Failed to open SQLite database at {}", path.display()))?;
        restrict_permissions(path);
        restrict_sidecar_permissions(path);
        connection
            .busy_timeout(Duration::from_secs(5))
            .context("Failed to configure the SQLite busy timeout")?;

        let database = Self {
            connection,
            cipher: key.as_ref().map(Cipher::new),
            key,
            path: path.to_path_buf(),
        };
        database.migrate()?;

        if database.cipher.is_some() {
            database.encrypt_plaintext_rows()?;
        } else if database.get_meta(ENCRYPTION_MARKER)?.is_some() {
            return Err(anyhow!(
                "The SQLite database at {} is encrypted. Start the app normally so it can load the master key.",
                path.display()
            ));
        }

        Ok(database)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn key(&self) -> Option<Key> {
        self.key
    }

    fn encrypt(&self, value: &str) -> Result<String> {
        match &self.cipher {
            Some(cipher) => cipher.encrypt(value),
            None => Ok(value.to_string()),
        }
    }

    fn decrypt(&self, stored: &str) -> Result<String> {
        match &self.cipher {
            Some(cipher) if is_encrypted(stored) => cipher.decrypt(stored),
            Some(_) => Ok(stored.to_string()),
            None if is_encrypted(stored) => Err(anyhow!(
                "The stored value is encrypted but no master key is loaded."
            )),
            None => Ok(stored.to_string()),
        }
    }

    fn encrypt_plaintext_rows(&self) -> Result<()> {
        let Some(cipher) = self.cipher.as_ref() else {
            return Ok(());
        };

        let transaction = self
            .connection
            .unchecked_transaction()
            .context("Failed to start the encryption migration")?;

        let secrets: Vec<(String, String)> = {
            let mut statement = transaction
                .prepare("SELECT id, secret FROM secrets")
                .context("Failed to prepare the encryption migration")?;
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .context("Failed to read secrets for encryption")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .context("Failed to read secrets for encryption")?
        };

        for (id, secret) in secrets {
            if is_encrypted(&secret) {
                continue;
            }
            transaction
                .execute(
                    "UPDATE secrets SET secret = ? WHERE id = ?",
                    params![cipher.encrypt(&secret)?, id],
                )
                .context("Failed to encrypt a stored secret")?;
        }

        if let Some(stored) = transaction
            .query_row(
                "SELECT value FROM meta WHERE key = ?",
                params![NOTION_API_KEY_ID],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .context("Failed to read the Notion API key for encryption")?
            && !is_encrypted(&stored)
        {
            transaction
                .execute(
                    "UPDATE meta SET value = ? WHERE key = ?",
                    params![cipher.encrypt(&stored)?, NOTION_API_KEY_ID],
                )
                .context("Failed to encrypt the Notion API key")?;
        }

        transaction
            .execute(
                "INSERT INTO meta (key, value) VALUES (?, ?)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![ENCRYPTION_MARKER, ENCRYPTION_VERSION],
            )
            .context("Failed to record the encryption version")?;

        transaction
            .commit()
            .context("Failed to commit the encryption migration")?;

        Ok(())
    }

    fn migrate(&self) -> Result<()> {
        self.connection
            .execute_batch(
                "
                CREATE TABLE IF NOT EXISTS secrets (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    username TEXT,
                    secret TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (datetime('now'))
                );

                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                ",
            )
            .context("Failed to run SQLite migrations")?;
        Ok(())
    }

    pub fn list_items(&self) -> Result<Vec<SecretItem>> {
        let mut statement = self
            .connection
            .prepare("SELECT id, title FROM secrets ORDER BY title")
            .context("Failed to prepare secret list query")?;

        let rows = statement
            .query_map([], |row| {
                Ok(SecretItem {
                    id: row.get(0)?,
                    title: row.get(1)?,
                })
            })
            .context("Failed to query secrets")?;

        let mut items = Vec::new();
        for row in rows {
            items.push(row.context("Failed to read a secret row")?);
        }
        Ok(items)
    }

    pub fn create_item(&self, title: &str, username: Option<&str>, secret: &str) -> Result<String> {
        if title.trim().is_empty() {
            return Err(anyhow!("An item title is required."));
        }

        if secret.is_empty() {
            return Err(anyhow!("The API secret is required."));
        }

        let id = uuid::Uuid::new_v4().to_string();
        let stored = self.encrypt(secret)?;

        self.connection
            .execute(
                "INSERT INTO secrets (id, title, username, secret) VALUES (?, ?, ?, ?)",
                params![id, title.trim(), username.unwrap_or(""), stored],
            )
            .context("Failed to insert secret into database")?;

        Ok(id)
    }

    pub fn get_secret(&self, id: &str) -> Result<Option<String>> {
        let mut statement = self
            .connection
            .prepare("SELECT secret FROM secrets WHERE id = ?")
            .context("Failed to prepare secret lookup query")?;

        let mut rows = statement
            .query(params![id])
            .context("Failed to query the secret")?;

        if let Some(row) = rows.next().context("Failed to read secret value")? {
            let stored: String = row.get(0).context("Failed to read secret value")?;
            return self.decrypt(&stored).map(Some);
        }

        Ok(None)
    }

    pub fn copy_secret_to_clipboard(
        &self,
        reference: Option<&str>,
        title: &str,
    ) -> Result<CopyOutcome> {
        // Resolve the same way deletes and updates do: exact reference first,
        // then a unique title match when the reference has gone stale or empty.
        let reference_display = reference
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("(none)");
        let id = self
            .resolve_credential_id(reference, title)?
            .ok_or_else(|| self.missing_reference_error(reference_display, title))?;
        let mut secret = self
            .get_secret(&id)?
            .ok_or_else(|| self.missing_reference_error(reference_display, title))?;

        let outcome = copy_to_clipboard(&secret);
        secret.zeroize();
        outcome
    }

    /// Names the database that was searched and how much it holds. A Notion
    /// reference can point at a row that lives in a different database file
    /// (for example a store that was replaced), and the path is the only way
    /// to tell that apart from a genuinely deleted credential. An empty store
    /// is called out separately because it almost always means the database
    /// was reset or a stale `DB_PATH` is pointing somewhere else, not that the
    /// Notion page is wrong.
    fn missing_reference_error(&self, reference: &str, title: &str) -> anyhow::Error {
        let stored = self.stored_secret_count().unwrap_or(0);

        if stored == 0 {
            return anyhow!(
                "No secret found for '{title}' (reference '{reference}') in {} — the store is EMPTY. \
                 This database was likely reset, or DB_PATH points at the wrong file. \
                 Restore a backup into that path, or re-import the credentials.",
                self.path.display()
            );
        }

        anyhow!(
            "No secret found for '{title}' (reference '{reference}') in {} — {stored} stored. \
             The Notion reference may point at a different database file.",
            self.path.display()
        )
    }

    /// Number of secrets currently stored in this database.
    pub fn stored_secret_count(&self) -> Result<usize> {
        let count: i64 = self
            .connection
            .query_row("SELECT COUNT(*) FROM secrets", [], |row| row.get(0))
            .context("Failed to count the stored secrets")?;

        Ok(count as usize)
    }

    /// Whether the database is sealed under the loaded master key.
    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    /// Snapshot of the store's health for the startup banner. Counts and the
    /// key check are cheap; this is what lets the UI call out an empty store
    /// or a master-key mismatch before the user tries to copy or overwrite data.
    pub fn store_health(&self) -> StoreHealth {
        let secret_count = self.stored_secret_count().unwrap_or(0);
        let (has_notion_key, notion_key_mismatch) = match self.get_notion_api_key() {
            Ok(Some(_)) => (true, false),
            Ok(None) => (false, false),
            Err(_) => (false, true),
        };
        let key_mismatch = notion_key_mismatch || self.has_undecryptable_secret();

        StoreHealth {
            secret_count,
            encrypted: self.is_encrypted(),
            has_notion_key,
            key_mismatch,
        }
    }

    /// Verifies the loaded master key actually decrypts this store. Opening a
    /// database is lazy (secrets decrypt per read), so an interrupted master
    /// key rotation can leave the primary Keychain slot holding a key that
    /// decrypts nothing. Returns `true` when every stored secret and the Notion
    /// API key decrypt under the loaded key (and for unencrypted stores, which
    /// need no key at all).
    pub fn verify_master_key(&self) -> bool {
        let Some(cipher) = self.cipher.as_ref() else {
            return true;
        };

        let mut statement = match self.connection.prepare("SELECT secret FROM secrets") {
            Ok(statement) => statement,
            Err(_) => return false,
        };
        let rows = match statement.query_map([], |row| row.get::<_, String>(0)) {
            Ok(rows) => rows,
            Err(_) => return false,
        };
        for stored in rows {
            let Ok(stored) = stored else { return false };
            if cipher.decrypt(&stored).is_err() {
                return false;
            }
        }

        let Ok(Some(stored)) = self
            .connection
            .query_row(
                "SELECT value FROM meta WHERE key = ?",
                params![NOTION_API_KEY_ID],
                |row| row.get::<_, String>(0),
            )
            .optional()
        else {
            return true;
        };
        cipher.decrypt(&stored).is_ok()
    }

    fn has_undecryptable_secret(&self) -> bool {
        let Ok(mut statement) = self
            .connection
            .prepare("SELECT secret FROM secrets LIMIT 1")
        else {
            return false;
        };

        let result: rusqlite::Result<Option<String>> = statement
            .query_row([], |row| row.get::<_, String>(0))
            .optional();

        match result {
            Ok(Some(stored)) => self.decrypt(&stored).is_err(),
            _ => false,
        }
    }

    /// Copies the secrets (and the Notion token) from another database file
    /// into this one, inserting only rows whose id is not already present.
    /// This is the in-app recovery path for an empty store: point it at a
    /// backup (`credentials.db.locked-*`) and every recoverable secret comes
    /// back. The backup must open with the master key already loaded here;
    /// otherwise its encrypted rows cannot be read and an error is returned
    /// before anything is written.
    pub fn restore_from_backup(&self, backup_path: &Path) -> Result<usize> {
        if !backup_path.exists() {
            let hint = if backup_path.is_relative() {
                " Paths are resolved from the app's working directory; use an absolute path."
            } else {
                ""
            };
            bail!("Backup file not found: {}.{hint}", backup_path.display());
        }

        if backup_path.is_dir() {
            bail!("Backup path is a directory: {}.", backup_path.display());
        }

        let canonical_backup = std::fs::canonicalize(backup_path).ok();
        let canonical_live = std::fs::canonicalize(&self.path).ok();
        if backup_path == self.path
            || (canonical_backup.is_some() && canonical_backup == canonical_live)
        {
            bail!("The backup file is the same as the open database.");
        }

        let backup = Connection::open_with_flags(
            backup_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("Failed to open backup {}", backup_path.display()))?;

        // A plaintext backup (older build, or no key was loaded) can be read
        // directly; an encrypted one needs the key this database already holds.
        let backup_has_marker: Option<String> = backup
            .query_row(
                "SELECT value FROM meta WHERE key = ?",
                params![ENCRYPTION_MARKER],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or(None);

        let backup_cipher = match backup_has_marker.as_deref() {
            Some(_) => match self.key.as_ref() {
                Some(key) => Some(Cipher::new(key)),
                None => bail!(
                    "The backup is encrypted but this database was opened without a master key."
                ),
            },
            None => None,
        };

        let rows: Vec<(String, String, Option<String>, String)> = {
            let mut statement = backup
                .prepare("SELECT id, title, username, secret FROM secrets")
                .context("Failed to read secrets from the backup")?;
            let mapped = statement
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .context("Failed to query backup secrets")?;
            mapped
                .collect::<rusqlite::Result<Vec<_>>>()
                .context("Failed to collect backup secrets")?
        };

        // Decrypt every row under the backup's key (if any) before writing, so
        // a wrong key fails cleanly instead of half-restoring plaintext rows.
        let mut restored: Vec<(String, String, Option<String>, String)> = Vec::new();
        for (id, title, username, stored) in rows {
            let plaintext = match (&backup_cipher, is_encrypted(&stored)) {
                (Some(cipher), true) => cipher.decrypt(&stored)?,
                (None, true) => bail!(
                    "The backup is encrypted but no master key is loaded; restore is not possible."
                ),
                (_, false) => stored,
            };
            restored.push((id, title, username, plaintext));
        }

        let transaction = self
            .connection
            .unchecked_transaction()
            .context("Failed to start the restore")?;

        let mut count = 0;
        for (id, title, username, mut plaintext) in restored {
            let stored = self.encrypt(&plaintext);
            plaintext.zeroize();
            let stored = stored?;
            let changed = transaction
                .execute(
                    "INSERT INTO secrets (id, title, username, secret)
                     VALUES (?, ?, ?, ?)
                     ON CONFLICT(id) DO NOTHING",
                    params![id, title, username, stored],
                )
                .context("Failed to restore a secret")?;
            count += changed;
        }

        // Carry the Notion token over only when this store does not already
        // have one, so a restore never clobbers a freshly entered key.
        let has_local_key = self.get_notion_api_key()?.is_some();
        if !has_local_key
            && let Ok(Some(stored)) = backup
                .query_row(
                    "SELECT value FROM meta WHERE key = ?",
                    params![NOTION_API_KEY_ID],
                    |row| row.get::<_, String>(0),
                )
                .optional()
        {
            let mut plaintext = match (&backup_cipher, is_encrypted(&stored)) {
                (Some(cipher), true) => cipher.decrypt(&stored)?,
                (None, true) => {
                    bail!("The backup's Notion key is encrypted but no master key is loaded.")
                }
                (_, false) => stored,
            };
            let encrypted = self.encrypt(&plaintext);
            plaintext.zeroize();
            transaction
                .execute(
                    "INSERT INTO meta (key, value) VALUES (?, ?)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    params![NOTION_API_KEY_ID, encrypted?],
                )
                .context("Failed to restore the Notion API key")?;
        }

        transaction
            .commit()
            .context("Failed to commit the restore")?;

        Ok(count)
    }

    pub fn set_notion_api_key(&self, key: &str) -> Result<()> {
        if key.trim().is_empty() {
            return Err(anyhow!("The Notion API key must not be empty."));
        }

        let stored = self.encrypt(key.trim())?;
        self.set_meta(NOTION_API_KEY_ID, &stored)
            .context("Failed to store the Notion API key")?;

        Ok(())
    }

    pub fn get_notion_api_key(&self) -> Result<Option<String>> {
        self.get_meta(NOTION_API_KEY_ID)?
            .map(|value| self.decrypt(&value))
            .transpose()
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let mut statement = self
            .connection
            .prepare("SELECT value FROM meta WHERE key = ?")
            .context("Failed to prepare meta lookup query")?;

        statement
            .query_row(params![key], |row| row.get::<_, String>(0))
            .optional()
            .context("Failed to read meta value")
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.connection
            .execute(
                "INSERT INTO meta (key, value) VALUES (?, ?)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .context("Failed to store meta value")?;

        Ok(())
    }

    pub fn delete_notion_api_key(&self) -> Result<()> {
        let rows_affected = self
            .connection
            .execute("DELETE FROM meta WHERE key = ?", params![NOTION_API_KEY_ID])
            .context("Failed to delete Notion API key from database")?;

        if rows_affected == 0 {
            return Err(anyhow!("No Notion API key found in database."));
        }

        Ok(())
    }

    /// Decrypts a stored value when necessary and seals it under the new cipher.
    /// Plaintext rows (written by an older build) are encrypted as-is.
    fn reencrypt(old_cipher: &Cipher, new_cipher: &Cipher, stored: &str) -> Result<String> {
        let plaintext = if is_encrypted(stored) {
            old_cipher.decrypt(stored)?
        } else {
            stored.to_string()
        };
        new_cipher.encrypt(&plaintext)
    }

    /// Re-encrypts every stored secret and the Notion API key under a new
    /// master key. All replacement values are computed before anything is
    /// written, and the writes happen in one transaction, so a failure leaves
    /// the database exactly as it was. On success the in-memory cipher is
    /// switched to the new key; the caller is responsible for persisting the
    /// new key (Keychain or environment) afterwards.
    pub fn rotate_master_key(&mut self, new_key: &Key) -> Result<()> {
        let Some(old_cipher) = self.cipher.as_ref() else {
            bail!("The database was opened without a master key; rotation requires a loaded key.");
        };
        let new_cipher = Cipher::new(new_key);

        let mut updates: Vec<(String, String)> = Vec::new();
        {
            let mut statement = self
                .connection
                .prepare("SELECT id, secret FROM secrets")
                .context("Failed to read secrets for the master key rotation")?;
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .context("Failed to read secrets for the master key rotation")?;

            for row in rows {
                let (id, stored): (String, String) =
                    row.context("Failed to read a secret row for rotation")?;
                updates.push((id, Self::reencrypt(old_cipher, &new_cipher, &stored)?));
            }
        }

        let notion_update: Option<String> = {
            let stored = self
                .connection
                .query_row(
                    "SELECT value FROM meta WHERE key = ?",
                    params![NOTION_API_KEY_ID],
                    |row| row.get::<_, String>(0),
                )
                .optional()
                .context("Failed to read the Notion API key for rotation")?;

            stored
                .map(|value| Self::reencrypt(old_cipher, &new_cipher, &value))
                .transpose()?
        };

        let transaction = self
            .connection
            .unchecked_transaction()
            .context("Failed to start the master key rotation")?;

        for (id, value) in &updates {
            transaction
                .execute(
                    "UPDATE secrets SET secret = ? WHERE id = ?",
                    params![value, id],
                )
                .context("Failed to re-encrypt a stored secret")?;
        }

        if let Some(value) = &notion_update {
            transaction
                .execute(
                    "UPDATE meta SET value = ? WHERE key = ?",
                    params![value, NOTION_API_KEY_ID],
                )
                .context("Failed to re-encrypt the Notion API key")?;
        }

        transaction
            .commit()
            .context("Failed to commit the master key rotation")?;

        self.cipher = Some(new_cipher);
        self.key = Some(*new_key);

        Ok(())
    }

    pub fn update_credential(
        &self,
        reference: Option<&str>,
        title: &str,
        new_title: &str,
        new_secret: Option<&str>,
    ) -> Result<bool> {
        let new_title = new_title.trim();

        if new_title.is_empty() {
            return Err(anyhow!("A credential name is required."));
        }

        let Some(id) = self.resolve_credential_id(reference, title)? else {
            return Ok(false);
        };

        match new_secret.filter(|secret| !secret.is_empty()) {
            Some(secret) => {
                let stored = self.encrypt(secret)?;
                self.connection.execute(
                    "UPDATE secrets SET title = ?, secret = ? WHERE id = ?",
                    params![new_title, stored, id],
                )
            }
            None => self.connection.execute(
                "UPDATE secrets SET title = ? WHERE id = ?",
                params![new_title, id],
            ),
        }
        .context("Failed to update credential in database")?;

        Ok(true)
    }

    /// Resolves a Notion `Credential Reference` (plus the displayed title as a
    /// fallback) to the id of the matching local secret row. Exposed so the UI
    /// can validate a delete target before mutating anything in Notion.
    pub fn resolve_credential_id(
        &self,
        reference: Option<&str>,
        title: &str,
    ) -> Result<Option<String>> {
        let reference = reference.map(str::trim).filter(|value| !value.is_empty());

        if let Some(reference) = reference {
            let id = reference.strip_prefix("sqlite://").unwrap_or(reference);
            if self.contains_secret(id)? {
                return Ok(Some(id.to_string()));
            }
        }

        // The Notion reference can drift from the local database (for example
        // after editing the page or migrating stores), so fall back to the
        // displayed title when it identifies exactly one stored secret.
        let ids = self.item_ids_by_title(title)?;

        match ids.as_slice() {
            [id] => Ok(Some(id.clone())),
            [] => Ok(None),
            _ => Err(anyhow!(
                "Multiple local secrets are named '{}'; make the credential reference unambiguous.",
                title.trim()
            )),
        }
    }

    /// True when a secret with this id exists in this database.
    pub fn contains_secret(&self, id: &str) -> Result<bool> {
        let count: i64 = self
            .connection
            .query_row(
                "SELECT COUNT(*) FROM secrets WHERE id = ?",
                params![id],
                |row| row.get(0),
            )
            .context("Failed to check whether the credential exists")?;

        Ok(count > 0)
    }

    /// True when a credential with this title already exists, optionally
    /// excluding a row id (used during updates).
    pub fn title_exists_excluding(&self, title: &str, exclude_id: Option<&str>) -> Result<bool> {
        let count: i64 = match exclude_id {
            Some(id) => self.connection.query_row(
                "SELECT COUNT(*) FROM secrets WHERE title = ? COLLATE NOCASE AND id != ?",
                params![title.trim(), id],
                |row| row.get(0),
            ),
            None => self.connection.query_row(
                "SELECT COUNT(*) FROM secrets WHERE title = ? COLLATE NOCASE",
                params![title.trim()],
                |row| row.get(0),
            ),
        }
        .context("Failed to check whether the title exists")?;

        Ok(count > 0)
    }

    /// True when a credential with this title already exists. Matching is
    /// case-insensitive, mirroring how titles are resolved on copy and delete,
    /// so a near-duplicate name cannot slip in and make the fallback ambiguous.
    pub fn title_exists(&self, title: &str) -> Result<bool> {
        self.title_exists_excluding(title, None)
    }

    /// True when this exact secret value is already stored for another
    /// credential, optionally excluding a row id (used during updates/rotations).
    pub fn secret_exists_excluding(&self, secret: &str, exclude_id: Option<&str>) -> Result<bool> {
        if secret.is_empty() {
            return Ok(false);
        }

        let mut statement = self
            .connection
            .prepare("SELECT id, secret FROM secrets")
            .context("Failed to prepare the secret lookup")?;

        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .context("Failed to query stored secrets")?;

        for row in rows {
            let (id, stored) = row.context("Failed to read a stored secret")?;
            if exclude_id == Some(id.as_str()) {
                continue;
            }
            let mut plaintext = self.decrypt(&stored)?;
            let matched = plaintext == secret;
            plaintext.zeroize();
            if matched {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// True when this exact secret value is already stored for another
    /// credential. Stored secrets are encrypted, so every row is decrypted and
    /// compared in plaintext; a match means the same API key is being reused.
    pub fn secret_exists(&self, secret: &str) -> Result<bool> {
        self.secret_exists_excluding(secret, None)
    }

    /// Deletes a row previously returned by [`Database::resolve_credential_id`].
    pub fn delete_credential_by_id(&self, id: &str) -> Result<bool> {
        let rows_affected = self
            .connection
            .execute("DELETE FROM secrets WHERE id = ?", params![id])
            .context("Failed to delete credential from database")?;

        Ok(rows_affected > 0)
    }

    /// Deletes every row from the `secrets` table and reports how many were
    /// removed. This is a hard reset for a store whose Notion references no
    /// longer match any local secret: it clears the unusable rows in one step
    /// instead of deleting each credential individually. The Notion API key and
    /// other `meta` values are left untouched.
    pub fn wipe_secrets(&self) -> Result<usize> {
        let rows_affected = self
            .connection
            .execute("DELETE FROM secrets", [])
            .context("Failed to wipe the secrets table")?;

        Ok(rows_affected)
    }

    fn item_ids_by_title(&self, title: &str) -> Result<Vec<String>> {
        let mut statement = self
            .connection
            .prepare("SELECT id FROM secrets WHERE title = ? COLLATE NOCASE")
            .context("Failed to prepare credential title lookup")?;

        let rows = statement
            .query_map(params![title.trim()], |row| row.get(0))
            .context("Failed to query credentials by title")?;

        let mut ids = Vec::new();
        for row in rows {
            ids.push(row.context("Failed to read a credential row")?);
        }

        Ok(ids)
    }
}

fn copy_to_clipboard(text: &str) -> Result<CopyOutcome> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut clipboard_error: Option<String> = None;

    match Command::new("pbcopy")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(mut clipboard) => {
            clipboard
                .stdin
                .take()
                .context("Could not access clipboard input")?
                .write_all(text.as_bytes())
                .context("Failed to copy credential to clipboard")?;

            let output = clipboard
                .wait_with_output()
                .context("Failed to complete clipboard operation")?;

            if output.status.success() {
                schedule_clipboard_clear(text.to_string());
                return Ok(CopyOutcome::Clipboard);
            }

            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            clipboard_error = Some(if stderr.is_empty() {
                format!("pbcopy exited with status {}", output.status)
            } else {
                format!("pbcopy failed: {stderr}")
            });
        }
        Err(_) => {
            // pbcopy not available (e.g., inside Docker/Linux container)
        }
    }

    if stdout_fallback_enabled(std::env::var(STDOUT_FALLBACK_ENV).ok().as_deref()) {
        println!("{}", text);
        return Ok(CopyOutcome::Stdout);
    }

    if let Some(error) = clipboard_error {
        return Err(anyhow!(
            "{error}. Set {STDOUT_FALLBACK_ENV}=1 to print the secret to stdout instead."
        ));
    }

    Err(anyhow!(
        "Clipboard unavailable (pbcopy not found). Set {STDOUT_FALLBACK_ENV}=1 to print the secret to stdout instead."
    ))
}

pub fn stdout_secret_fallback_allowed() -> bool {
    stdout_fallback_enabled(std::env::var(STDOUT_FALLBACK_ENV).ok().as_deref())
}

// Pre-creates a missing database file with mode 0600 so there is no brief
// window where a new store inherits a permissive umask before SQLite opens it.
#[cfg(unix)]
fn ensure_private_file(path: &Path) {
    use std::os::unix::fs::OpenOptionsExt;

    let _ = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path);
}

#[cfg(not(unix))]
fn ensure_private_file(_path: &Path) {}

// Best-effort: the credential database should never be readable by other
// local users, whether it was just created or is being reopened. Failures
// (e.g. filesystems that do not support POSIX modes) are ignored.
#[cfg(unix)]
fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    if let Ok(metadata) = std::fs::metadata(path) {
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        let _ = std::fs::set_permissions(path, permissions);
    }
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) {}

#[cfg(unix)]
fn restrict_sidecar_permissions(path: &Path) {
    let base = path.as_os_str().to_string_lossy();
    for suffix in ["-journal", "-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{base}{suffix}"));
        if sidecar.exists() {
            restrict_permissions(&sidecar);
        }
    }
}

#[cfg(not(unix))]
fn restrict_sidecar_permissions(_path: &Path) {}

fn schedule_clipboard_clear(mut secret: String) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(CLIPBOARD_CLEAR_SECONDS));
        clear_clipboard_if_unchanged(secret.as_bytes());
        secret.zeroize();
    });
}

fn clear_clipboard_if_unchanged(secret: &[u8]) {
    use std::process::{Command, Stdio};

    let Ok(current) = Command::new("pbpaste").output() else {
        return;
    };

    if !current.status.success() || current.stdout != secret {
        return;
    }

    // Dropping the stdin handle closes it immediately, so pbcopy receives EOF
    // and replaces the clipboard with an empty string.
    if let Ok(mut clipboard) = Command::new("pbcopy").stdin(Stdio::piped()).spawn() {
        drop(clipboard.stdin.take());
        let _ = clipboard.wait();
    }
}

fn stdout_fallback_enabled(value: Option<&str>) -> bool {
    let Some(value) = value else {
        return false;
    };

    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn test_database() -> (Database, tempfile::TempDir) {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let path = directory.path().join("credentials.db");
        let database = Database::open(&path).expect("failed to open test database");
        (database, directory)
    }

    #[test]
    fn stdout_fallback_is_opt_in() {
        assert!(!stdout_fallback_enabled(None));
        assert!(!stdout_fallback_enabled(Some("")));
        assert!(!stdout_fallback_enabled(Some("0")));
        assert!(!stdout_fallback_enabled(Some("false")));
        assert!(stdout_fallback_enabled(Some("1")));
        assert!(stdout_fallback_enabled(Some(" TRUE ")));
        assert!(stdout_fallback_enabled(Some("yes")));
    }

    #[test]
    fn deletes_by_sqlite_reference() {
        let (database, _directory) = test_database();
        let id = database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");

        let resolved = database
            .resolve_credential_id(Some(&format!("sqlite://{id}")), "OpenAI")
            .expect("lookup should not fail")
            .expect("reference should resolve");
        database
            .delete_credential_by_id(&resolved)
            .expect("failed to delete credential");

        assert!(
            database
                .get_secret(&id)
                .expect("failed to read secret")
                .is_none()
        );
    }

    #[test]
    fn falls_back_to_title_when_reference_is_stale() {
        let (database, _directory) = test_database();
        let id = database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");

        let resolved = database
            .resolve_credential_id(Some("sqlite://missing-id"), "OpenAi")
            .expect("lookup should not fail")
            .expect("unique title should resolve");
        database
            .delete_credential_by_id(&resolved)
            .expect("failed to delete credential");

        assert!(
            database
                .get_secret(&id)
                .expect("failed to read secret")
                .is_none()
        );
    }

    #[test]
    fn falls_back_to_title_when_reference_is_absent() {
        let (database, _directory) = test_database();
        let id = database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");

        let resolved = database
            .resolve_credential_id(None, "  openai ")
            .expect("lookup should not fail")
            .expect("unique title should resolve");
        database
            .delete_credential_by_id(&resolved)
            .expect("failed to delete credential");

        assert!(
            database
                .get_secret(&id)
                .expect("failed to read secret")
                .is_none()
        );
    }

    #[test]
    fn reports_when_nothing_matches() {
        let (database, _directory) = test_database();

        let resolved = database
            .resolve_credential_id(Some("sqlite://missing-id"), "OpenAi")
            .expect("lookup should not fail");

        assert!(resolved.is_none());
    }

    #[test]
    fn refuses_to_guess_when_titles_are_ambiguous() {
        let (database, _directory) = test_database();
        database
            .create_item("OpenAI", None, "first")
            .expect("failed to create item");
        database
            .create_item("OpenAi", None, "second")
            .expect("failed to create item");

        let error = database
            .resolve_credential_id(Some("sqlite://missing-id"), "OpenAi")
            .expect_err("ambiguous lookup should fail");

        assert!(error.to_string().contains("Multiple local secrets"));
        assert_eq!(
            database.list_items().expect("failed to list items").len(),
            2
        );
    }

    #[test]
    fn updates_title_without_touching_the_secret() {
        let (database, _directory) = test_database();
        let id = database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");

        let updated = database
            .update_credential(
                Some(&format!("sqlite://{id}")),
                "OpenAI",
                "OpenAI Prod",
                None,
            )
            .expect("failed to update credential");

        assert!(updated);
        let items = database.list_items().expect("failed to list items");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "OpenAI Prod");
        assert_eq!(
            database.get_secret(&id).expect("failed to read secret"),
            Some("secret".to_string())
        );
    }

    #[test]
    fn replaces_the_secret_when_provided() {
        let (database, _directory) = test_database();
        let id = database
            .create_item("OpenAI", None, "old-secret")
            .expect("failed to create item");

        database
            .update_credential(
                Some(&format!("sqlite://{id}")),
                "OpenAI",
                "OpenAI",
                Some("new-secret"),
            )
            .expect("failed to update credential");

        assert_eq!(
            database.get_secret(&id).expect("failed to read secret"),
            Some("new-secret".to_string())
        );
    }

    #[test]
    fn update_falls_back_to_title_when_reference_is_stale() {
        let (database, _directory) = test_database();
        let id = database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");

        let updated = database
            .update_credential(Some("sqlite://missing-id"), "openai", "Renamed", None)
            .expect("failed to update credential");

        assert!(updated);
        assert_eq!(
            database.get_secret(&id).expect("failed to read secret"),
            Some("secret".to_string())
        );
        assert_eq!(
            database.list_items().expect("failed to list items")[0].title,
            "Renamed"
        );
    }

    #[test]
    fn update_reports_when_nothing_matches() {
        let (database, _directory) = test_database();

        let updated = database
            .update_credential(Some("sqlite://missing-id"), "OpenAI", "Renamed", None)
            .expect("lookup should not fail");

        assert!(!updated);
    }

    #[test]
    fn deletes_notion_api_key() {
        let (database, _directory) = test_database();
        database
            .set_notion_api_key("test-key-123")
            .expect("failed to set key");

        assert_eq!(
            database.get_notion_api_key().expect("failed to get key"),
            Some("test-key-123".to_string())
        );

        database
            .delete_notion_api_key()
            .expect("failed to delete key");

        assert_eq!(
            database
                .get_notion_api_key()
                .expect("failed to get key after delete"),
            None
        );
    }

    #[test]
    fn reports_missing_notion_api_key_on_delete() {
        let (database, _directory) = test_database();

        let error = database
            .delete_notion_api_key()
            .expect_err("deletion should fail");

        assert!(error.to_string().contains("No Notion API key found"));
    }

    fn encrypted_test_database() -> (Database, tempfile::TempDir) {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let path = directory.path().join("credentials.db");
        let database =
            Database::open_with_key(&path, [7u8; 32]).expect("failed to open encrypted database");
        (database, directory)
    }

    fn raw_secret(database: &Database, id: &str) -> String {
        database
            .connection
            .query_row(
                "SELECT secret FROM secrets WHERE id = ?",
                params![id],
                |row| row.get(0),
            )
            .expect("failed to read raw secret")
    }

    #[test]
    fn encrypts_secrets_at_rest() {
        let (database, _directory) = encrypted_test_database();
        let id = database
            .create_item("OpenAI", None, "sk-plaintext")
            .expect("failed to create item");

        assert_eq!(
            database.get_secret(&id).expect("failed to read secret"),
            Some("sk-plaintext".to_string())
        );
        let raw = raw_secret(&database, &id);
        assert!(raw.starts_with("enc:v1:"));
        assert_ne!(raw, "sk-plaintext");
    }

    #[test]
    fn title_exists_is_case_insensitive() {
        let (database, _directory) = test_database();
        database
            .create_item("OpenAI", None, "sk-openai")
            .expect("failed to create item");

        assert!(database.title_exists("OpenAI").expect("check"));
        assert!(database.title_exists("openai").expect("check"));
        assert!(database.title_exists("  OpenAI  ").expect("check"));
        assert!(!database.title_exists("NVIDIA").expect("check"));
    }

    #[test]
    fn secret_exists_detects_a_duplicate_value() {
        let (database, _directory) = encrypted_test_database();
        database
            .create_item("OpenAI", None, "sk-shared")
            .expect("failed to create item");

        assert!(database.secret_exists("sk-shared").expect("check"));
        assert!(!database.secret_exists("sk-other").expect("check"));
        // An empty secret is never reported as a duplicate.
        assert!(!database.secret_exists("").expect("check"));
    }

    #[test]
    fn encrypts_notion_api_key_at_rest() {
        let (database, _directory) = encrypted_test_database();
        database
            .set_notion_api_key("secret_notion_token")
            .expect("failed to set key");

        let raw = database
            .get_meta("notion-api-key")
            .expect("failed to read meta")
            .expect("missing meta value");
        assert!(raw.starts_with("enc:v1:"));
        assert_eq!(
            database.get_notion_api_key().expect("failed to get key"),
            Some("secret_notion_token".to_string())
        );
    }

    #[test]
    fn migrates_plaintext_rows_when_opened_with_a_key() {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let path = directory.path().join("credentials.db");

        let id = {
            let database = Database::open(&path).expect("failed to open plaintext database");
            let id = database
                .create_item("OpenAI", None, "secret")
                .expect("failed to create item");
            database
                .set_notion_api_key("notion-token")
                .expect("failed to set key");
            id
        };

        let database = Database::open_with_key(&path, [3u8; 32]).expect("failed to reopen");

        assert_eq!(
            database.get_secret(&id).expect("failed to read secret"),
            Some("secret".to_string())
        );
        assert_eq!(
            database.get_notion_api_key().expect("failed to get key"),
            Some("notion-token".to_string())
        );
        assert!(raw_secret(&database, &id).starts_with("enc:v1:"));
        assert_eq!(
            database
                .get_meta("encryption")
                .expect("failed to read marker")
                .as_deref(),
            Some("v1")
        );
    }

    #[test]
    fn reencrypts_plaintext_rows_written_after_migration() {
        let (database, _directory) = encrypted_test_database();
        let path = database.path().to_path_buf();
        let id = database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");
        database
            .connection
            .execute(
                "UPDATE secrets SET secret = 'legacy-plain' WHERE id = ?",
                params![id],
            )
            .expect("failed to downgrade a row");
        drop(database);

        let database = Database::open_with_key(&path, [7u8; 32]).expect("failed to reopen");

        assert!(raw_secret(&database, &id).starts_with("enc:v1:"));
        assert_eq!(
            database.get_secret(&id).expect("failed to read secret"),
            Some("legacy-plain".to_string())
        );
    }

    #[test]
    fn plaintext_open_refuses_an_encrypted_database() {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let path = directory.path().join("credentials.db");

        {
            let database =
                Database::open_with_key(&path, [7u8; 32]).expect("failed to open encrypted db");
            database
                .create_item("OpenAI", None, "secret")
                .expect("failed to create item");
        }

        let error = match Database::open(&path) {
            Ok(_) => panic!("plaintext open should fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("encrypted"));
    }

    #[test]
    fn a_different_key_cannot_decrypt() {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let path = directory.path().join("credentials.db");

        let id = {
            let database =
                Database::open_with_key(&path, [7u8; 32]).expect("failed to open encrypted db");
            database
                .create_item("OpenAI", None, "secret")
                .expect("failed to create item")
        };

        let database =
            Database::open_with_key(&path, [8u8; 32]).expect("failed to reopen with other key");
        assert!(database.get_secret(&id).is_err());
    }

    #[test]
    fn replacement_secrets_are_encrypted() {
        let (database, _directory) = encrypted_test_database();
        let id = database
            .create_item("OpenAI", None, "old-secret")
            .expect("failed to create item");

        database
            .update_credential(
                Some(&format!("sqlite://{id}")),
                "OpenAI",
                "OpenAI",
                Some("new-secret"),
            )
            .expect("failed to update credential");

        assert_eq!(
            database.get_secret(&id).expect("failed to read secret"),
            Some("new-secret".to_string())
        );
        assert!(raw_secret(&database, &id).starts_with("enc:v1:"));
    }

    #[test]
    fn rotation_reencrypts_every_value_under_the_new_key() {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let path = directory.path().join("credentials.db");
        let old_key: Key = [7u8; 32];
        let new_key: Key = [9u8; 32];

        let id = {
            let database = Database::open_with_key(&path, old_key).expect("failed to open");
            database
                .create_item("OpenAI", None, "secret")
                .expect("failed to create item")
        };

        {
            let mut database = Database::open_with_key(&path, old_key).expect("failed to reopen");
            database
                .set_notion_api_key("notion-token")
                .expect("failed to set key");
            database
                .rotate_master_key(&new_key)
                .expect("rotation should succeed");

            assert_eq!(
                database.get_secret(&id).expect("failed to read secret"),
                Some("secret".to_string())
            );
            assert_eq!(
                database.get_notion_api_key().expect("failed to get key"),
                Some("notion-token".to_string())
            );
        }

        // The rotated database opens and decrypts with the new key only.
        let database = Database::open_with_key(&path, new_key).expect("failed to reopen");
        assert_eq!(
            database.get_secret(&id).expect("failed to read secret"),
            Some("secret".to_string())
        );

        let old = Database::open_with_key(&path, old_key).expect("old key still opens the file");
        assert!(old.get_secret(&id).is_err());
    }

    #[test]
    fn verify_master_key_detects_an_interrupted_rotation() {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let path = directory.path().join("credentials.db");
        let old_key: Key = [7u8; 32];
        let new_key: Key = [9u8; 32];

        {
            let database =
                Database::open_with_key(&path, old_key).expect("failed to open encrypted db");
            database
                .create_item("OpenAI", None, "secret")
                .expect("failed to create item");
        }

        // Unencrypted stores need no key at all.
        let plain_path = directory.path().join("plaintext.db");
        let plaintext = Database::open(&plain_path).expect("failed plaintext open");
        assert!(plaintext.verify_master_key());

        // The key that encrypted the store verifies.
        let database = Database::open_with_key(&path, old_key).expect("failed to reopen");
        assert!(database.verify_master_key());

        // A different key opens lazily but fails verification: the interrupted
        // rotation case the startup recovery relies on.
        let mismatched = Database::open_with_key(&path, new_key).expect("lazy open succeeds");
        assert!(!mismatched.verify_master_key());
    }

    #[test]
    fn verify_master_key_covers_the_notion_api_key() {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let path = directory.path().join("credentials.db");

        let database =
            Database::open_with_key(&path, [7u8; 32]).expect("failed to open encrypted db");
        database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");
        database
            .set_notion_api_key("notion-token")
            .expect("failed to set notion key");
        assert!(database.verify_master_key());

        // Corrupt only the Notion key row: verification must still fail even
        // though the secrets row would decrypt under the same key.
        database
            .connection
            .execute(
                "UPDATE meta SET value = 'enc:v1:garbage' WHERE key = ?",
                params![NOTION_API_KEY_ID],
            )
            .expect("failed to corrupt meta row");
        assert!(!database.verify_master_key());
    }

    #[test]
    fn rotation_keeps_plaintext_rows_working() {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let path = directory.path().join("credentials.db");

        let mut database =
            Database::open_with_key(&path, [7u8; 32]).expect("failed to open encrypted db");
        let id = database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");
        database
            .connection
            .execute(
                "UPDATE secrets SET secret = 'legacy-plain' WHERE id = ?",
                params![id],
            )
            .expect("failed to downgrade a row");

        database
            .rotate_master_key(&[9u8; 32])
            .expect("rotation should succeed");

        assert_eq!(
            database.get_secret(&id).expect("failed to read secret"),
            Some("legacy-plain".to_string())
        );
        assert!(raw_secret(&database, &id).starts_with("enc:v1:"));
    }

    #[test]
    fn rotation_requires_a_loaded_key() {
        let (mut database, _directory) = test_database();

        let error = database
            .rotate_master_key(&[1u8; 32])
            .expect_err("rotation without a key should fail");

        assert!(error.to_string().contains("without a master key"));
    }

    #[test]
    fn copy_falls_back_to_a_unique_title_when_the_reference_is_stale() {
        let (database, _directory) = test_database();
        let id = database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");

        // The clipboard side effects are skipped under test by pointing at a
        // missing row; here we only assert the lookup resolution.
        let resolved = database
            .resolve_credential_id(Some("sqlite://missing-id"), "OpenAI")
            .expect("lookup should not fail");
        assert_eq!(resolved.as_deref(), Some(id.as_str()));

        assert!(
            database
                .resolve_credential_id(Some("sqlite://missing-id"), "Nope")
                .expect("lookup should not fail")
                .is_none()
        );
    }

    #[test]
    fn copy_error_calls_out_an_empty_store() {
        let (database, _directory) = test_database();

        let error = database
            .copy_secret_to_clipboard(Some("sqlite://missing-id"), "NVIDIA")
            .expect_err("copying from an empty store should fail");

        let message = format!("{error:#}");
        assert!(message.contains("store is EMPTY"), "unexpected: {message}");
        assert!(message.contains("reset"), "unexpected: {message}");
    }

    #[test]
    fn copy_error_reports_remaining_secrets_when_not_empty() {
        let (database, _directory) = test_database();
        database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");

        let error = database
            .copy_secret_to_clipboard(Some("sqlite://missing-id"), "NVIDIA")
            .expect_err("copying a missing reference should fail");

        let message = format!("{error:#}");
        assert!(message.contains("1 stored"), "unexpected: {message}");
        assert!(
            message.contains("different database file"),
            "unexpected: {message}"
        );
    }

    #[test]
    fn store_health_reports_an_empty_store() {
        let (database, _directory) = test_database();

        let health = database.store_health();

        assert_eq!(health.secret_count, 0);
        assert!(!health.encrypted);
        assert!(!health.has_notion_key);
    }

    #[test]
    fn store_health_reflects_secrets_and_notion_key() {
        let (database, _directory) = encrypted_test_database();
        database
            .create_item("OpenAI", None, "secret")
            .expect("failed to create item");
        database
            .set_notion_api_key("ntn_test")
            .expect("failed to store notion key");

        let health = database.store_health();

        assert_eq!(health.secret_count, 1);
        assert!(health.encrypted);
        assert!(health.has_notion_key);
    }

    #[test]
    fn restore_from_backup_recovers_secrets_into_an_empty_store() {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let live_path = directory.path().join("credentials.db");
        let backup_path = directory.path().join("credentials.db.locked-backup");
        let key: Key = [7u8; 32];

        // Seed the backup with two encrypted secrets and a Notion token.
        {
            let backup = Database::open_with_key(&backup_path, key).expect("failed to open backup");
            backup
                .create_item("OpenAI", None, "sk-openai")
                .expect("failed to seed backup");
            backup
                .create_item("NVIDIA", None, "nvapi-nvidia")
                .expect("failed to seed backup");
            backup
                .set_notion_api_key("ntn_backup")
                .expect("failed to seed notion key");
        }

        // The live store is empty but sealed under the same master key.
        let live = Database::open_with_key(&live_path, key).expect("failed to open live store");
        assert_eq!(live.store_health().secret_count, 0);

        let restored = live
            .restore_from_backup(&backup_path)
            .expect("restore should succeed");

        assert_eq!(restored, 2);
        assert_eq!(live.store_health().secret_count, 2);
        assert_eq!(
            live.get_notion_api_key().expect("read key").as_deref(),
            Some("ntn_backup")
        );
    }

    #[test]
    fn restore_from_backup_skips_ids_that_already_exist() {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let live_path = directory.path().join("credentials.db");
        let backup_path = directory.path().join("credentials.db.locked-backup");
        let key: Key = [7u8; 32];

        let backup_id = {
            let backup = Database::open_with_key(&backup_path, key).expect("failed to open backup");
            backup
                .create_item("OpenAI", None, "sk-openai")
                .expect("failed to seed backup")
        };

        let live = Database::open_with_key(&live_path, key).expect("failed to open live store");
        live.create_item("OpenAI", None, "sk-live")
            .expect("failed to seed live");
        // Align the live id with the backup's so the restore hits a duplicate.
        live.connection
            .execute(
                "UPDATE secrets SET id = ? WHERE title = 'OpenAI'",
                params![backup_id],
            )
            .expect("failed to align ids");

        let restored = live
            .restore_from_backup(&backup_path)
            .expect("restore should succeed");

        // The id already exists, so nothing new is inserted and the live
        // secret value is preserved.
        assert_eq!(restored, 0);
        assert_eq!(live.store_health().secret_count, 1);
        assert_eq!(
            live.get_secret(&backup_id).expect("read secret").as_deref(),
            Some("sk-live")
        );
    }

    #[test]
    fn restore_from_backup_rejects_a_missing_file() {
        let directory = tempfile::tempdir().expect("failed to create temp directory");
        let live = Database::open(directory.path().join("credentials.db").as_path())
            .expect("failed to open live store");

        let error = live
            .restore_from_backup(&directory.path().join("does-not-exist.db"))
            .expect_err("missing backup should fail");

        assert!(format!("{error:#}").contains("Backup file not found"));
        // Absolute paths need no working-directory hint.
        assert!(!format!("{error:#}").contains("absolute path"));

        let relative_error = live
            .restore_from_backup(Path::new("no-such-backup.db"))
            .expect_err("missing relative backup should fail");

        assert!(format!("{relative_error:#}").contains("absolute path"));
    }

    #[test]
    fn restore_from_backup_refuses_the_open_database() {
        let (database, _directory) = test_database();

        let error = database
            .restore_from_backup(database.path())
            .expect_err("restoring the open database should fail");

        assert!(format!("{error:#}").contains("same as the open database"));
    }

    #[test]
    fn restore_from_backup_rejects_directory_and_symlink_alias() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("credentials.db");
        let database = Database::open(&path).expect("open db");

        let dir_err = database
            .restore_from_backup(directory.path())
            .expect_err("directory should fail");
        assert!(format!("{dir_err:#}").contains("directory"));

        #[cfg(unix)]
        {
            let link = directory.path().join("alias.db");
            std::os::unix::fs::symlink(&path, &link).expect("symlink");
            let link_err = database
                .restore_from_backup(&link)
                .expect_err("symlink to live db should fail");
            assert!(format!("{link_err:#}").contains("same as the open database"));
        }
    }

    #[test]
    fn store_health_reports_key_mismatch() {
        let directory = tempfile::tempdir().expect("temp dir");
        let path = directory.path().join("credentials.db");
        {
            let database = Database::open_with_key(&path, [1u8; 32]).expect("open");
            database
                .create_item("OpenAI", None, "sk-one")
                .expect("create");
            database
                .set_notion_api_key("ntn_secret")
                .expect("set notion key");
        }

        let wrong = Database::open_with_key(&path, [2u8; 32]).expect("reopen with wrong key");
        let health = wrong.store_health();
        assert!(health.key_mismatch);
        assert!(!health.has_notion_key);
    }

    #[test]
    fn excluding_helpers_ignore_the_current_row() {
        let (database, _directory) = encrypted_test_database();
        let id = database
            .create_item("OpenAI", None, "sk-one")
            .expect("create");

        assert!(
            !database
                .title_exists_excluding("openai", Some(&id))
                .expect("check")
        );
        assert!(
            database
                .title_exists_excluding("openai", None)
                .expect("check")
        );
        assert!(
            !database
                .secret_exists_excluding("sk-one", Some(&id))
                .expect("check")
        );
        assert!(
            database
                .secret_exists_excluding("sk-one", None)
                .expect("check")
        );
    }
}
