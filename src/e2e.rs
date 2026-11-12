//! End-to-end coverage: drives the storage pipeline the way a real session
//! does — encrypted database open, the full credential lifecycle, master key
//! rotation, and cleanup — through public APIs only, with a throwaway key and
//! a temporary database. No Keychain, no network, no clipboard.

use crate::crypto::Key;
use crate::secrets::Database;

/// One flowing scenario covering the app's main flows against an encrypted
/// database, asserting at every step.
#[test]
fn full_credential_lifecycle_on_an_encrypted_database() {
    let directory = tempfile::tempdir().expect("temp directory");
    let path = directory.path().join("credentials.db");
    let key: Key = [0x42; 32];
    let reference = |id: &str| format!("sqlite://{id}");

    // Startup: the app opens the database and records the encryption marker.
    let mut database = Database::open_with_key(&path, key).expect("open");
    assert_eq!(
        database
            .get_meta("encryption")
            .expect("meta read")
            .as_deref(),
        Some("v1")
    );

    // Add Credential → Create a new credential.
    let id = database
        .create_item("OpenAI", None, "sk-e2e-original")
        .expect("create");

    // Copy flow: the exact reference resolves and decrypts.
    let resolved = database
        .resolve_credential_id(Some(&reference(&id)), "OpenAI")
        .expect("resolve")
        .expect("reference resolves");
    assert_eq!(resolved, id);
    assert_eq!(
        database.get_secret(&resolved).expect("read").as_deref(),
        Some("sk-e2e-original")
    );

    // Copy flow after reference drift: a unique title still resolves.
    let drifted = database
        .resolve_credential_id(Some("sqlite://missing"), "OpenAI")
        .expect("resolve")
        .expect("title fallback resolves");
    assert_eq!(drifted, id);

    // Update Credential: rename and replace the secret.
    assert!(
        database
            .update_credential(
                Some(&reference(&id)),
                "OpenAI",
                "OpenAI Prod",
                Some("sk-e2e-replacement"),
            )
            .expect("update")
    );
    assert_eq!(
        database.get_secret(&id).expect("read").as_deref(),
        Some("sk-e2e-replacement")
    );

    // Store Notion API Key: sealed on the way in, readable on the way out.
    database
        .set_notion_api_key("secret_notion_token")
        .expect("store key");
    assert_eq!(
        database.get_notion_api_key().expect("read").as_deref(),
        Some("secret_notion_token")
    );

    // Rotate Master Key: everything must survive the re-encryption.
    let rotated_key: Key = [0x99; 32];
    database
        .rotate_master_key(&rotated_key)
        .expect("rotate master key");
    assert_eq!(
        database.get_secret(&id).expect("read").as_deref(),
        Some("sk-e2e-replacement")
    );
    assert_eq!(
        database.get_notion_api_key().expect("read").as_deref(),
        Some("secret_notion_token")
    );

    // Restart with the new key: the on-disk state decrypts.
    drop(database);
    let database = Database::open_with_key(&path, rotated_key).expect("reopen");
    let items = database.list_items().expect("list");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "OpenAI Prod");
    assert_eq!(
        database.get_secret(&items[0].id).expect("read").as_deref(),
        Some("sk-e2e-replacement")
    );

    // The database file stays owner-only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "database file must be mode 600");
    }

    // A different key can no longer decrypt the rotated database.
    {
        let wrong = Database::open_with_key(&path, key).expect("open with the old key");
        assert!(
            wrong.get_secret(&id).is_err(),
            "the pre-rotation key must not decrypt anything"
        );
    }

    // Delete Credential: even with a stale reference, the unique title wins.
    let target = database
        .resolve_credential_id(Some("sqlite://gone"), "openai prod")
        .expect("resolve")
        .expect("title fallback resolves");
    assert!(database.delete_credential_by_id(&target).expect("delete"));
    assert!(database.get_secret(&id).expect("read").is_none());
    assert!(database.list_items().expect("list").is_empty());

    // Notion API key lifecycle ends with a clean delete and a reported miss.
    database.delete_notion_api_key().expect("delete key");
    let error = database
        .delete_notion_api_key()
        .expect_err("second delete should fail");
    assert!(error.to_string().contains("No Notion API key found"));
}
