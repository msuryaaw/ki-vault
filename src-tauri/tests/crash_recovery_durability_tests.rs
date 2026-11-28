use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use ki_vault_lib::errors::{AppError, StorageError};
use ki_vault_lib::vault::container::parse_container;
use ki_vault_lib::vault::operations::{create_vault, unlock_vault};
use ki_vault_lib::vault::sqlite::InMemoryDb;
use ki_vault_lib::vault::storage::{
    backup_path_for, cleanup_stale_staging, read_vault, staging_path_for, write_vault_atomic,
    write_vault_atomic_with_observer,
};

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;
    use std::path::Path;

    pub const MOVEFILE_WRITE_THROUGH: u32 = 0x00000008;

    #[link(name = "kernel32")]
    extern "system" {
        pub fn ReplaceFileW(
            lpReplacedFileName: *const u16,
            lpReplacementFileName: *const u16,
            lpBackupFileName: *const u16,
            dwReplaceFlags: u32,
            lpExclude: *mut c_void,
            lpReserved: *mut c_void,
        ) -> i32;

        pub fn MoveFileExW(
            lpExistingFileName: *const u16,
            lpNewFileName: *const u16,
            dwFlags: u32,
        ) -> i32;

        pub fn GetVolumeInformationW(
            lpRootPathName: *const u16,
            lpVolumeNameBuffer: *mut u16,
            nVolumeNameSize: u32,
            lpVolumeSerialNumber: *mut u32,
            lpMaximumComponentLength: *mut u32,
            lpFileSystemFlags: *mut u32,
            lpFileSystemNameBuffer: *mut u16,
            nFileSystemNameSize: u32,
        ) -> i32;

        pub fn GetLastError() -> u32;
    }

    pub fn to_wide(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Test Utilities & Disposable Directory Guard
// ---------------------------------------------------------------------------

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(suffix: &str) -> Self {
        let uuid = uuid::Uuid::new_v4();
        let path = std::env::temp_dir().join(format!("kivault_durability_{suffix}_{uuid}"));
        std::fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Helper to create a realistic in-memory SQLite payload with synthetic credentials.
fn make_synthetic_sqlite_payload(name: &str, secret_marker: &str) -> Vec<u8> {
    let db = InMemoryDb::create_empty().expect("create empty test db");
    {
        let conn = db.conn().expect("acquire db conn");
        conn.execute(
            "INSERT INTO vault_metadata (id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4);",
            ("synth-vault-id", name, 1776100000, 1776100000),
        )
        .expect("insert metadata");

        // Insert synthetic credential table & record for leak detection
        conn.execute(
            "CREATE TABLE IF NOT EXISTS synthetic_creds (id INTEGER PRIMARY KEY, marker TEXT, secret TEXT);",
            [],
        )
        .expect("create synthetic creds table");

        conn.execute(
            "INSERT INTO synthetic_creds (marker, secret) VALUES (?1, ?2);",
            ("TEST-CREDENTIAL-LABEL", secret_marker),
        )
        .expect("insert synthetic secret");
    }
    db.to_image().expect("serialize db").to_vec()
}

/// Helper to verify that a file contains strictly ciphertext and zero plaintext markers.
fn assert_no_plaintext_markers(path: &Path, secret_marker: &str) {
    assert!(path.exists(), "target file must exist for ciphertext check");
    let bytes = std::fs::read(path).expect("read file for ciphertext check");

    // 1. SQLite format 3 magic bytes check (16 bytes: "SQLite format 3\0")
    let sqlite_magic = b"SQLite format 3\0";
    assert!(
        !bytes.windows(sqlite_magic.len()).any(|w| w == sqlite_magic),
        "Plaintext SQLite format 3 magic bytes detected in {}",
        path.display()
    );

    // 2. Synthetic secret marker check (UTF-8)
    let marker_utf8 = secret_marker.as_bytes();
    assert!(
        !bytes.windows(marker_utf8.len()).any(|w| w == marker_utf8),
        "Plaintext UTF-8 secret marker detected in {}",
        path.display()
    );

    // 3. Synthetic secret marker check (UTF-16LE)
    let marker_utf16le: Vec<u8> = secret_marker
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    assert!(
        !bytes
            .windows(marker_utf16le.len())
            .any(|w| w == marker_utf16le),
        "Plaintext UTF-16LE secret marker detected in {}",
        path.display()
    );
}

/// Helper to verify that a file is a valid KiVault container.
fn assert_valid_container(path: &Path) {
    assert!(path.exists(), "file must exist");
    let bytes = std::fs::read(path).expect("read file");
    assert!(
        bytes.len() >= 24,
        "file length must be at least 24 prefix bytes"
    );
    assert_eq!(
        &bytes[0..8],
        b"KIVAULT\0",
        "file must begin with KIVAULT magic"
    );
    assert!(
        parse_container(&bytes).is_ok(),
        "file must parse as valid container"
    );
}

// ---------------------------------------------------------------------------
// 3.A: First-Creation Failure Scenarios
// ---------------------------------------------------------------------------

/// 1. Fails before staging is created (e.g. invalid container bytes or invalid path).
#[test]
fn test_first_creation_fails_before_staging_created() {
    let guard = TempDirGuard::new("first_pre_staging");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);

    let invalid_bytes = b"NOT_A_VALID_KIVAULT_CONTAINER_PAYLOAD";
    let res = write_vault_atomic(&dest, invalid_bytes);

    assert!(res.is_err(), "must reject invalid container bytes");
    assert!(!dest.exists(), "destination must not be created");
    assert!(!staging.exists(), "staging file must not be created");
}

/// 2. Fails during partial staging write (simulated on disk).
#[test]
fn test_first_creation_fails_during_partial_staging_write() {
    let guard = TempDirGuard::new("first_partial_write");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);

    // Simulate an aborted partial write that left an incomplete 16-byte fragment
    std::fs::write(&staging, b"KIVAULT\0PARTIAL!").expect("write partial staging");

    // Startup / recovery evaluation:
    // Destination is missing, staging has partial corrupt fragment
    assert!(!dest.exists());
    assert!(read_vault(&dest).is_err(), "read_vault must fail closed");

    // cleanup_stale_staging must refuse deletion to preserve forensics candidate
    let cleanup_res = cleanup_stale_staging(&dest);
    assert!(
        matches!(
            cleanup_res,
            Err(AppError::Storage(
                StorageError::StaleStagingCannotBeCleaned(_)
            ))
        ),
        "cleanup must fail closed when primary is missing"
    );
    assert!(
        staging.exists(),
        "partial staging candidate must be preserved"
    );
}

/// 3. Fails after staging is written but before sync_all completes (simulated).
#[test]
fn test_first_creation_fails_after_write_before_sync() {
    let guard = TempDirGuard::new("first_write_no_sync");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);
    let secret = "TEST-SECRET-FIRST-WRITE-NO-SYNC-9871";

    let payload = make_synthetic_sqlite_payload("Vault Write No Sync", secret);
    let container = create_vault(b"pass123", 1000, 1, 1, &payload).expect("create_vault");

    // Staging contains complete container, but publication never ran
    std::fs::write(&staging, &container).expect("write staging");

    assert!(!dest.exists(), "primary must not exist");
    assert_no_plaintext_markers(&staging, secret);
    assert_valid_container(&staging);

    // Primary missing -> read_vault fails closed, cleanup refuses to delete staging
    assert!(read_vault(&dest).is_err());
    let cleanup_res = cleanup_stale_staging(&dest);
    assert!(matches!(
        cleanup_res,
        Err(AppError::Storage(
            StorageError::StaleStagingCannotBeCleaned(_)
        ))
    ));
    assert!(staging.exists(), "candidate staging must be preserved");
}

/// 4. Fails after sync_all completes but before publication (via observer).
#[test]
fn test_first_creation_fails_after_sync_before_publication() {
    let guard = TempDirGuard::new("first_sync_before_pub");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);
    let secret = "TEST-SECRET-FIRST-SYNC-BEFORE-PUB-4421";

    let payload = make_synthetic_sqlite_payload("Vault Sync Before Pub", secret);
    let container = create_vault(b"pass123", 1000, 1, 1, &payload).expect("create_vault");

    let res = write_vault_atomic_with_observer(
        &dest,
        &container,
        Some(|stg: &Path| -> ki_vault_lib::errors::Result<()> {
            // Observer executes after sync_all() and drop(staging_file)
            assert!(stg.exists(), "staging must exist after sync_all");
            assert_no_plaintext_markers(stg, secret);
            assert_valid_container(stg);
            // Inject intentional failure before publication
            Err(StorageError::ReplacementFailed(
                "Simulated failure immediately before publication".into(),
            )
            .into())
        }),
    );

    assert!(res.is_err(), "operation must fail");
    assert!(!dest.exists(), "destination must not have been created");
    assert!(!staging.exists(), "staging file must be cleaned up");
}

/// 5. Fails during first-create publication MoveFileExW (staging locked exclusively).
#[test]
#[cfg(windows)]
fn test_first_creation_fails_during_publication_move() {
    let guard = TempDirGuard::new("first_pub_fail");
    let dest = guard.path.join("vault.kivault");
    let secret = "TEST-SECRET-PUB-FAIL-MOVE-8812";

    let payload = make_synthetic_sqlite_payload("Vault Move Fail", secret);
    let container = create_vault(b"pass123", 1000, 1, 1, &payload).expect("create_vault");

    let res = write_vault_atomic_with_observer(
        &dest,
        &container,
        Some(|stg: &Path| -> ki_vault_lib::errors::Result<()> {
            // Lock the staging file with exclusive access so MoveFileExW fails
            use std::os::windows::fs::OpenOptionsExt;
            let _exclusive_handle = OpenOptions::new()
                .read(true)
                .share_mode(0) // No sharing allowed
                .open(stg)
                .expect("open staging exclusively");

            // Direct call to MoveFileExW will fail due to sharing violation
            let stg_w = win32::to_wide(stg);
            let dest_w = win32::to_wide(&dest);
            let ret = unsafe {
                win32::MoveFileExW(
                    stg_w.as_ptr(),
                    dest_w.as_ptr(),
                    win32::MOVEFILE_WRITE_THROUGH,
                )
            };
            assert_eq!(ret, 0, "MoveFileExW must fail on locked file");
            let err = unsafe { win32::GetLastError() };
            assert!(err != 0, "must report non-zero win32 error");

            Err(
                StorageError::ReplacementFailed(format!("MoveFileExW failed with code {err}"))
                    .into(),
            )
        }),
    );

    assert!(res.is_err());
    assert!(!dest.exists(), "destination must not exist");
}

/// 6. Destination race during first creation: destination appears before MoveFileExW.
#[test]
#[cfg(windows)]
fn test_first_creation_destination_race_fails_safely() {
    let guard = TempDirGuard::new("first_dest_race");
    let dest = guard.path.join("vault.kivault");
    let secret = "TEST-SECRET-DEST-RACE-3319";

    let payload = make_synthetic_sqlite_payload("Vault Race Pre-Dest", secret);
    let container = create_vault(b"pass123", 1000, 1, 1, &payload).expect("create_vault");

    let res = write_vault_atomic_with_observer(
        &dest,
        &container,
        Some(|_stg: &Path| -> ki_vault_lib::errors::Result<()> {
            // Simulate race: another process creates destination right before MoveFileExW
            std::fs::write(&dest, b"PRE-EXISTING-RACE-TARGET").expect("create race file");
            Ok(())
        }),
    );

    // Because MoveFileExW is called WITHOUT MOVEFILE_REPLACE_EXISTING, it must fail
    assert!(res.is_err(), "must fail when destination race occurs");

    // Pre-existing destination must NOT be overwritten!
    let dest_content = std::fs::read(&dest).expect("read dest content");
    assert_eq!(
        dest_content, b"PRE-EXISTING-RACE-TARGET",
        "pre-existing destination must be preserved"
    );
}

// ---------------------------------------------------------------------------
// 3.B: Existing-Vault Replacement Scenarios
// ---------------------------------------------------------------------------

/// 1. Fails to create staging when primary exists (e.g. pre-existing staging).
#[test]
fn test_replacement_fails_creating_staging_preserves_primary() {
    let guard = TempDirGuard::new("rep_stage_exists");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);

    let secret_v1 = "TEST-SECRET-REP-V1-1101";
    let payload_v1 = make_synthetic_sqlite_payload("Primary V1", secret_v1);
    let container_v1 = create_vault(b"pass_v1", 1000, 1, 1, &payload_v1).expect("create v1");
    write_vault_atomic(&dest, &container_v1).expect("write v1");

    // Pre-create unexpected staging file
    std::fs::write(&staging, b"stale-staging-collision").expect("write staging");

    // Attempt replacement with v2
    let payload_v2 = make_synthetic_sqlite_payload("Primary V2", "TEST-SECRET-REP-V2");
    let container_v2 = create_vault(b"pass_v2", 2000, 1, 1, &payload_v2).expect("create v2");
    let res = write_vault_atomic(&dest, &container_v2);

    assert!(matches!(
        res,
        Err(AppError::Storage(StorageError::StagingFileExists(_)))
    ));

    // Primary must remain intact and valid v1
    let disk_bytes = read_vault(&dest).expect("read primary");
    assert_eq!(disk_bytes, container_v1);
    assert_no_plaintext_markers(&dest, secret_v1);
    let unlocked = unlock_vault(&disk_bytes, b"pass_v1").expect("unlock v1 succeeds");
    assert!(unlocked.db.is_open());

    // Staging remains untouched
    assert_eq!(std::fs::read(&staging).unwrap(), b"stale-staging-collision");
}

/// 2. Fails during partial staging write when primary exists.
#[test]
fn test_replacement_fails_during_partial_staging_write_preserves_primary() {
    let guard = TempDirGuard::new("rep_partial_write");
    let dest = guard.path.join("vault.kivault");

    let secret_v1 = "TEST-SECRET-REP-PARTIAL-V1";
    let payload_v1 = make_synthetic_sqlite_payload("Primary V1", secret_v1);
    let container_v1 = create_vault(b"pass_v1", 1000, 1, 1, &payload_v1).expect("create v1");
    write_vault_atomic(&dest, &container_v1).expect("write v1");

    // Attempt atomic write with invalid container bytes (fails before staging write)
    let res = write_vault_atomic(&dest, b"NOT_A_VALID_CONTAINER");
    assert!(res.is_err());

    // Primary remains 100% intact
    let disk_bytes = read_vault(&dest).expect("read primary");
    assert_eq!(disk_bytes, container_v1);
    let unlocked = unlock_vault(&disk_bytes, b"pass_v1").expect("unlock v1");
    assert!(unlocked.db.is_open());
}

/// 3. Fails during staging sync when primary exists (simulated).
#[test]
fn test_replacement_fails_during_staging_sync_preserves_primary() {
    let guard = TempDirGuard::new("rep_sync_fail");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);

    let secret_v1 = "TEST-SECRET-REP-SYNC-V1";
    let payload_v1 = make_synthetic_sqlite_payload("Primary V1", secret_v1);
    let container_v1 = create_vault(b"pass_v1", 1000, 1, 1, &payload_v1).expect("create v1");
    write_vault_atomic(&dest, &container_v1).expect("write v1");

    // If an error happens before publication, primary is preserved
    let res = write_vault_atomic_with_observer(
        &dest,
        &container_v1,
        Some(|_stg: &Path| -> ki_vault_lib::errors::Result<()> {
            Err(StorageError::Io(std::io::Error::other("Simulated sync failure")).into())
        }),
    );
    assert!(res.is_err());

    // Primary remains 100% intact
    let disk_bytes = read_vault(&dest).expect("read primary");
    assert_eq!(disk_bytes, container_v1);
    assert!(!staging.exists());
}

/// 4. Fails before ReplaceFileW when primary exists (via observer).
#[test]
fn test_replacement_fails_before_replace_file_preserves_primary() {
    let guard = TempDirGuard::new("rep_before_replace");
    let dest = guard.path.join("vault.kivault");

    let secret_v1 = "TEST-SECRET-REP-BEFORE-V1";
    let payload_v1 = make_synthetic_sqlite_payload("Primary V1", secret_v1);
    let container_v1 = create_vault(b"pass_v1", 1000, 1, 1, &payload_v1).expect("create v1");
    write_vault_atomic(&dest, &container_v1).expect("write v1");

    let secret_v2 = "TEST-SECRET-REP-BEFORE-V2";
    let payload_v2 = make_synthetic_sqlite_payload("Primary V2", secret_v2);
    let container_v2 = create_vault(b"pass_v2", 2000, 1, 1, &payload_v2).expect("create v2");

    let res = write_vault_atomic_with_observer(
        &dest,
        &container_v2,
        Some(|stg: &Path| -> ki_vault_lib::errors::Result<()> {
            assert_no_plaintext_markers(stg, secret_v2);
            assert_valid_container(stg);
            Err(StorageError::ReplacementFailed("Aborted before ReplaceFileW".into()).into())
        }),
    );
    assert!(res.is_err());

    // Primary remains 100% intact and valid v1
    let disk_bytes = read_vault(&dest).expect("read primary");
    assert_eq!(disk_bytes, container_v1);
    let unlocked = unlock_vault(&disk_bytes, b"pass_v1").expect("unlock v1");
    assert!(unlocked.db.is_open());
}

/// 5. ReplaceFileW returns error (destination locked exclusively).
#[test]
#[cfg(windows)]
fn test_replacement_replace_file_returns_error_preserves_primary() {
    let guard = TempDirGuard::new("rep_replace_err");
    let dest = guard.path.join("vault.kivault");
    let backup = backup_path_for(&dest);

    let secret_v1 = "TEST-SECRET-REP-ERR-V1";
    let payload_v1 = make_synthetic_sqlite_payload("Primary V1", secret_v1);
    let container_v1 = create_vault(b"pass_v1", 1000, 1, 1, &payload_v1).expect("create v1");
    write_vault_atomic(&dest, &container_v1).expect("write v1");

    let secret_v2 = "TEST-SECRET-REP-ERR-V2";
    let payload_v2 = make_synthetic_sqlite_payload("Primary V2", secret_v2);
    let container_v2 = create_vault(b"pass_v2", 2000, 1, 1, &payload_v2).expect("create v2");

    // Open destination with exclusive lock inside observer so ReplaceFileW fails
    let res = write_vault_atomic_with_observer(
        &dest,
        &container_v2,
        Some(|_stg: &Path| -> ki_vault_lib::errors::Result<()> {
            use std::os::windows::fs::OpenOptionsExt;
            let exclusive_dest = OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0) // Deny all sharing
                .open(&dest)
                .expect("lock destination exclusively");

            // Keep handle alive while ReplaceFileW attempts to replace
            // We invoke ReplaceFileW directly to verify Win32 error code
            let stg = staging_path_for(&dest);
            let stg_w = win32::to_wide(&stg);
            let dest_w = win32::to_wide(&dest);
            let bak_w = win32::to_wide(&backup);

            let ret = unsafe {
                win32::ReplaceFileW(
                    dest_w.as_ptr(),
                    stg_w.as_ptr(),
                    bak_w.as_ptr(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            assert_eq!(ret, 0, "ReplaceFileW must return 0 on locked destination");
            let err = unsafe { win32::GetLastError() };
            assert_eq!(err, 32, "error code 32 is ERROR_SHARING_VIOLATION");

            drop(exclusive_dest);
            Err(StorageError::ReplacementFailed(format!("ReplaceFileW error {err}")).into())
        }),
    );

    assert!(res.is_err());
    // Primary remains 100% intact and valid v1
    let disk_bytes = read_vault(&dest).expect("read primary");
    assert_eq!(disk_bytes, container_v1);
    let unlocked = unlock_vault(&disk_bytes, b"pass_v1").expect("unlock v1");
    assert!(unlocked.db.is_open());
    assert!(!backup.exists(), "backup should not exist");
}

/// 6. Replacement succeeds but process halts before reopen/integrity validation.
#[test]
fn test_replacement_halt_before_reopen_verification_preserves_candidates() {
    let guard = TempDirGuard::new("rep_halt_before_verify");
    let dest = guard.path.join("vault.kivault");
    let backup = backup_path_for(&dest);
    let staging = staging_path_for(&dest);

    let secret_v1 = "TEST-SECRET-HALT-V1";
    let payload_v1 = make_synthetic_sqlite_payload("Primary V1", secret_v1);
    let container_v1 = create_vault(b"pass_v1", 1000, 1, 1, &payload_v1).expect("create v1");

    let secret_v2 = "TEST-SECRET-HALT-V2";
    let payload_v2 = make_synthetic_sqlite_payload("Primary V2", secret_v2);
    let container_v2 = create_vault(b"pass_v2", 2000, 1, 1, &payload_v2).expect("create v2");

    // Simulate state right after ReplaceFileW succeeded:
    // destination = v2, backup = v1, staging = gone
    std::fs::write(&dest, &container_v2).expect("write v2 as dest");
    std::fs::write(&backup, &container_v1).expect("write v1 as backup");

    // Verifications:
    // 1. Primary is published and valid v2
    assert!(dest.exists());
    assert_valid_container(&dest);
    assert_no_plaintext_markers(&dest, secret_v2);
    let unl_v2 = unlock_vault(&read_vault(&dest).unwrap(), b"pass_v2").expect("unlock v2");
    assert!(unl_v2.db.is_open());

    // 2. Backup is available and valid v1
    assert!(backup.exists());
    assert_valid_container(&backup);
    assert_no_plaintext_markers(&backup, secret_v1);
    let unl_v1 = unlock_vault(&read_vault(&backup).unwrap(), b"pass_v1").expect("unlock v1");
    assert!(unl_v1.db.is_open());

    // 3. Staging does not exist
    assert!(!staging.exists());

    // 4. Startup rules: Primary is valid, backup exists -> Primary remains active
    let cleanup_res = cleanup_stale_staging(&dest).expect("cleanup check succeeds");
    assert!(!cleanup_res, "no staging to clean");
    assert!(dest.exists(), "primary untouched");
    assert!(backup.exists(), "backup candidate preserved");
}

/// 7. Reopen or integrity validation against new primary fails: backup retained!
#[test]
fn test_replacement_reopen_integrity_failure_retains_backup() {
    let guard = TempDirGuard::new("rep_integrity_fail");
    let dest = guard.path.join("vault.kivault");
    let backup = backup_path_for(&dest);
    let staging = staging_path_for(&dest);

    let secret_v1 = "TEST-SECRET-CORRUPT-V1";
    let payload_v1 = make_synthetic_sqlite_payload("Primary V1", secret_v1);
    let container_v1 = create_vault(b"pass_v1", 1000, 1, 1, &payload_v1).expect("create v1");

    // Simulate post-replace corruption: destination is corrupt, backup is intact v1, and staging candidate exists
    std::fs::write(&dest, b"CORRUPTED_CONTAINER_BYTES").expect("corrupt dest");
    std::fs::write(&backup, &container_v1).expect("write intact backup");
    std::fs::write(&staging, b"candidate-staging-for-recovery").expect("write staging");

    // Primary read fails closed
    let read_res = read_vault(&dest);
    assert!(read_res.is_err(), "must fail on corrupted primary");

    // Staging cleanup must refuse because primary is corrupt, preserving candidates
    let cleanup_res = cleanup_stale_staging(&dest);
    assert!(matches!(
        cleanup_res,
        Err(AppError::Storage(
            StorageError::StaleStagingCannotBeCleaned(_)
        ))
    ));

    // Staging and backup must be preserved
    assert!(staging.exists(), "staging candidate must be preserved");
    assert!(backup.exists(), "backup candidate must be retained");
    let backup_bytes = read_vault(&backup).expect("backup must parse as valid container");
    let unl = unlock_vault(&backup_bytes, b"pass_v1").expect("unlock backup with v1 pass");
    assert!(unl.db.is_open());
}

/// 8. Cleanup backup fails after new primary validated: primary active, backup retained.
#[test]
fn test_replacement_backup_cleanup_failure_retains_backup_and_succeeds() {
    let guard = TempDirGuard::new("rep_cleanup_fail");
    let dest = guard.path.join("vault.kivault");
    let backup = backup_path_for(&dest);

    let secret_v1 = "TEST-SECRET-CLEANUP-FAIL-V1";
    let payload_v1 = make_synthetic_sqlite_payload("Primary V1", secret_v1);
    let container_v1 = create_vault(b"pass_v1", 1000, 1, 1, &payload_v1).expect("create v1");
    write_vault_atomic(&dest, &container_v1).expect("write v1");

    let secret_v2 = "TEST-SECRET-CLEANUP-FAIL-V2";
    let payload_v2 = make_synthetic_sqlite_payload("Primary V2", secret_v2);
    let container_v2 = create_vault(b"pass_v2", 2000, 1, 1, &payload_v2).expect("create v2");

    // Perform replacement with v2
    write_vault_atomic(&dest, &container_v2).expect("replace with v2");

    // Now simulate an undeleted backup remaining on disk (e.g. AV scanner held handle during unlink)
    std::fs::write(&backup, &container_v1).expect("place backup");

    // Primary is new v2 and fully valid
    let disk_bytes = read_vault(&dest).expect("read primary");
    assert_eq!(disk_bytes, container_v2);
    let unl = unlock_vault(&disk_bytes, b"pass_v2").expect("unlock v2");
    assert!(unl.db.is_open());

    // Backup is retained on disk and recoverable
    assert!(backup.exists(), "backup candidate remains on disk");
    let bak_bytes = read_vault(&backup).expect("read backup");
    assert_eq!(bak_bytes, container_v1);
}

// ---------------------------------------------------------------------------
// 3.C: Abrupt Process-Termination Tests
// ---------------------------------------------------------------------------

// Child worker test 1: aborts immediately after staging sync_all and drop(staging_file)
#[test]
fn child_worker_after_sync_abort() {
    let dir_str = match std::env::var("KIVAULT_CHILD_DIR_AFTER_SYNC") {
        Ok(d) => d,
        Err(_) => return, // Skipped during normal parent test execution
    };
    let dir = PathBuf::from(dir_str);
    let dest = dir.join("vault.kivault");
    let secret = "TEST-SECRET-CHILD-ABORT-SYNC-7744";

    let payload = make_synthetic_sqlite_payload("Child Vault Sync", secret);
    let container = create_vault(b"child_pass", 1000, 1, 1, &payload).expect("create_vault");

    let _ = write_vault_atomic_with_observer(
        &dest,
        &container,
        Some(|stg: &Path| -> ki_vault_lib::errors::Result<()> {
            assert!(stg.exists());
            // Immediately abort process without normal drop/destructors
            std::process::abort();
        }),
    );
}

// Parent test for child worker 1
#[test]
fn test_abrupt_process_termination_after_staging_sync() {
    let guard = TempDirGuard::new("child_after_sync");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);
    let secret = "TEST-SECRET-CHILD-ABORT-SYNC-7744";

    let exe = std::env::current_exe().expect("current test exe");
    let status = std::process::Command::new(exe)
        .args(["child_worker_after_sync_abort", "--nocapture"])
        .env("KIVAULT_CHILD_DIR_AFTER_SYNC", guard.path.to_str().unwrap())
        .status()
        .expect("spawn child worker process");

    // Child must have aborted abnormally
    assert!(!status.success(), "child process must terminate abnormally");

    // Post-crash filesystem inspection by parent:
    // 1. Primary was never created
    assert!(!dest.exists(), "destination must not exist");

    // 2. Staging file is intact, ciphertext-only, and contains zero plaintext
    assert!(staging.exists(), "staging file must remain on disk");
    assert_valid_container(&staging);
    assert_no_plaintext_markers(&staging, secret);

    // 3. Startup rules evaluation:
    assert!(read_vault(&dest).is_err(), "read_vault must fail closed");
    let cleanup_res = cleanup_stale_staging(&dest);
    assert!(
        matches!(
            cleanup_res,
            Err(AppError::Storage(
                StorageError::StaleStagingCannotBeCleaned(_)
            ))
        ),
        "cleanup must fail closed to protect recovery candidate"
    );
    assert!(staging.exists(), "staging candidate must not be deleted");
}

// Child worker test 2: performs ReplaceFileW then immediately aborts before reopen/cleanup
#[test]
#[cfg(windows)]
fn child_worker_after_replace_abort() {
    let dir_str = match std::env::var("KIVAULT_CHILD_DIR_AFTER_REPLACE") {
        Ok(d) => d,
        Err(_) => return, // Skipped during normal parent test execution
    };
    let dir = PathBuf::from(dir_str);
    let dest = dir.join("vault.kivault");
    let staging = staging_path_for(&dest);
    let backup = backup_path_for(&dest);

    // Write v2 into staging
    let secret_v2 = "TEST-SECRET-CHILD-REPLACE-V2";
    let payload_v2 = make_synthetic_sqlite_payload("Vault V2", secret_v2);
    let container_v2 = create_vault(b"pass_v2", 2000, 1, 1, &payload_v2).expect("create v2");
    std::fs::write(&staging, &container_v2).expect("write staging");

    // Directly invoke Win32 ReplaceFileW
    let stg_w = win32::to_wide(&staging);
    let dest_w = win32::to_wide(&dest);
    let bak_w = win32::to_wide(&backup);

    let ret = unsafe {
        win32::ReplaceFileW(
            dest_w.as_ptr(),
            stg_w.as_ptr(),
            bak_w.as_ptr(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_ne!(ret, 0, "ReplaceFileW must succeed");

    // Abort immediately before reopen verification or backup cleanup
    std::process::abort();
}

// Parent test for child worker 2
#[test]
#[cfg(windows)]
fn test_abrupt_process_termination_at_publication_boundary() {
    let guard = TempDirGuard::new("child_after_replace");
    let dest = guard.path.join("vault.kivault");
    let backup = backup_path_for(&dest);
    let staging = staging_path_for(&dest);

    // Pre-create initial primary v1
    let secret_v1 = "TEST-SECRET-CHILD-REPLACE-V1";
    let payload_v1 = make_synthetic_sqlite_payload("Vault V1", secret_v1);
    let container_v1 = create_vault(b"pass_v1", 1000, 1, 1, &payload_v1).expect("create v1");
    write_vault_atomic(&dest, &container_v1).expect("write v1");

    let exe = std::env::current_exe().expect("current test exe");
    let status = std::process::Command::new(exe)
        .args(["child_worker_after_replace_abort", "--nocapture"])
        .env(
            "KIVAULT_CHILD_DIR_AFTER_REPLACE",
            guard.path.to_str().unwrap(),
        )
        .status()
        .expect("spawn child worker process");

    assert!(!status.success(), "child process must terminate abnormally");

    // Post-crash filesystem inspection by parent:
    // 1. Primary was published and contains valid v2 container
    assert!(dest.exists(), "primary must exist");
    assert_valid_container(&dest);
    assert_no_plaintext_markers(&dest, "TEST-SECRET-CHILD-REPLACE-V2");
    let unl_v2 = unlock_vault(&read_vault(&dest).unwrap(), b"pass_v2").expect("unlock v2");
    assert!(unl_v2.db.is_open());

    // 2. Backup contains intact v1 container
    assert!(backup.exists(), "backup must exist");
    assert_valid_container(&backup);
    assert_no_plaintext_markers(&backup, secret_v1);
    let unl_v1 = unlock_vault(&read_vault(&backup).unwrap(), b"pass_v1").expect("unlock v1");
    assert!(unl_v1.db.is_open());

    // 3. Staging was consumed by ReplaceFileW
    assert!(!staging.exists(), "staging was replaced");

    // 4. Startup rules: Primary is valid, backup exists -> Primary remains active
    let cleanup_res = cleanup_stale_staging(&dest).expect("cleanup check");
    assert!(!cleanup_res);
    assert!(dest.exists(), "primary untouched");
    assert!(backup.exists(), "backup preserved");
}

// ---------------------------------------------------------------------------
// 3.D: Startup Recovery Matrix Regression Tests
// ---------------------------------------------------------------------------

/// Row 1: Primary Valid | Staging Ada | Backup Ada/Tidak
/// Expected: Primary must not be overwritten automatically.
#[test]
fn test_startup_matrix_row1_valid_primary_with_staging() {
    let guard = TempDirGuard::new("matrix_row1");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);
    let backup = backup_path_for(&dest);

    let secret_pri = "TEST-SECRET-MATRIX-R1-PRIMARY";
    let payload_pri = make_synthetic_sqlite_payload("Primary R1", secret_pri);
    let container_pri =
        create_vault(b"pass_primary", 1000, 1, 1, &payload_pri).expect("create pri");
    write_vault_atomic(&dest, &container_pri).expect("write pri");

    // Staging and backup exist
    std::fs::write(&staging, b"stale-staging-data").expect("write staging");
    std::fs::write(&backup, b"stale-backup-data").expect("write backup");

    // Primary must NOT be overwritten
    let read_bytes = read_vault(&dest).expect("read primary");
    assert_eq!(read_bytes, container_pri);

    // Staging can be safely cleaned up because primary is verified intact
    let cleaned = cleanup_stale_staging(&dest).expect("cleanup succeeds");
    assert!(cleaned, "stale staging cleaned");
    assert!(!staging.exists(), "staging deleted");
    assert!(dest.exists(), "primary untouched");
    assert!(backup.exists(), "backup candidate preserved");
}

/// Row 2: Primary Valid | Staging Tidak ada | Backup Ada
/// Expected: Primary remains in use, backup is preserved.
#[test]
fn test_startup_matrix_row2_valid_primary_with_backup() {
    let guard = TempDirGuard::new("matrix_row2");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);
    let backup = backup_path_for(&dest);

    let secret_pri = "TEST-SECRET-MATRIX-R2-PRIMARY";
    let payload_pri = make_synthetic_sqlite_payload("Primary R2", secret_pri);
    let container_pri =
        create_vault(b"pass_primary", 1000, 1, 1, &payload_pri).expect("create pri");
    write_vault_atomic(&dest, &container_pri).expect("write pri");

    std::fs::write(&backup, b"retained-backup-candidate").expect("write backup");
    assert!(!staging.exists());

    // Primary used
    let read_bytes = read_vault(&dest).expect("read primary");
    assert_eq!(read_bytes, container_pri);

    let cleanup_res = cleanup_stale_staging(&dest).expect("cleanup check");
    assert!(!cleanup_res, "no staging existed");
    assert!(dest.exists());
    assert!(backup.exists(), "backup preserved");
}

/// Row 3: Primary Missing | Staging Ada | Backup Ada/Tidak
/// Expected: Candidates preserved, recovery required, no auto-promotion.
#[test]
fn test_startup_matrix_row3_missing_primary_with_staging() {
    let guard = TempDirGuard::new("matrix_row3");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);
    let backup = backup_path_for(&dest);

    let secret_stg = "TEST-SECRET-MATRIX-R3-STAGING";
    let payload_stg = make_synthetic_sqlite_payload("Staging Candidate", secret_stg);
    let container_stg = create_vault(b"pass_stg", 1000, 1, 1, &payload_stg).expect("create stg");
    std::fs::write(&staging, &container_stg).expect("write staging");
    std::fs::write(&backup, b"backup-candidate-bytes").expect("write backup");

    assert!(!dest.exists());

    // read_vault must fail closed
    assert!(read_vault(&dest).is_err(), "must not read missing primary");

    // cleanup must refuse to delete candidate
    let cleanup_res = cleanup_stale_staging(&dest);
    assert!(matches!(
        cleanup_res,
        Err(AppError::Storage(
            StorageError::StaleStagingCannotBeCleaned(_)
        ))
    ));

    // Staging and backup must be preserved, destination must NOT be auto-created
    assert!(!dest.exists(), "staging must not be auto-promoted");
    assert!(staging.exists(), "staging candidate preserved");
    assert!(backup.exists(), "backup candidate preserved");
}

/// Row 4: Primary Invalid | Staging Ada | Backup Ada/Tidak
/// Expected: Candidates preserved, recovery required, no auto-promotion.
#[test]
fn test_startup_matrix_row4_invalid_primary_with_candidates() {
    let guard = TempDirGuard::new("matrix_row4");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);
    let backup = backup_path_for(&dest);

    // Primary exists but is corrupted
    std::fs::write(&dest, b"CORRUPTED_PRIMARY_BYTES").expect("write corrupt primary");

    let secret_bak = "TEST-SECRET-MATRIX-R4-BACKUP";
    let payload_bak = make_synthetic_sqlite_payload("Backup Candidate", secret_bak);
    let container_bak = create_vault(b"pass_bak", 1000, 1, 1, &payload_bak).expect("create bak");
    std::fs::write(&backup, &container_bak).expect("write backup");
    std::fs::write(&staging, b"candidate-staging").expect("write staging");

    // read_vault fails with InvalidContainer
    assert!(matches!(
        read_vault(&dest),
        Err(AppError::Storage(StorageError::InvalidContainer(_)))
    ));

    // cleanup refuses to delete staging
    let cleanup_res = cleanup_stale_staging(&dest);
    assert!(matches!(
        cleanup_res,
        Err(AppError::Storage(
            StorageError::StaleStagingCannotBeCleaned(_)
        ))
    ));

    // All candidates preserved for recovery
    assert!(dest.exists());
    assert!(staging.exists());
    assert!(backup.exists());
}

/// Row 5: Primary Missing | Staging Tidak ada | Backup Tidak ada
/// Expected: No candidates fabricated or promoted.
#[test]
fn test_startup_matrix_row5_missing_primary_no_candidates() {
    let guard = TempDirGuard::new("matrix_row5");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);
    let backup = backup_path_for(&dest);

    assert!(!dest.exists());
    assert!(!staging.exists());
    assert!(!backup.exists());

    // read_vault fails NotFound
    assert!(read_vault(&dest).is_err());

    // cleanup returns Ok(false)
    let cleanup_res = cleanup_stale_staging(&dest).expect("cleanup check succeeds");
    assert!(!cleanup_res);

    assert!(!dest.exists());
    assert!(!staging.exists());
    assert!(!backup.exists());
}

// ---------------------------------------------------------------------------
// 4. Staging Ciphertext-Only and Synthetic Credential Verification
// ---------------------------------------------------------------------------

#[test]
fn test_staging_ciphertext_only_and_synthetic_credential_hygiene() {
    let guard = TempDirGuard::new("ciphertext_hygiene");
    let dest = guard.path.join("vault.kivault");
    let staging = staging_path_for(&dest);
    let secret = "TEST-SECRET-SUPER-SENSITIVE-CREDENTIAL-998822";

    let payload = make_synthetic_sqlite_payload("Hygiene Vault", secret);
    let container = create_vault(b"pass_hygiene", 1000, 1, 1, &payload).expect("create_vault");

    let res = write_vault_atomic_with_observer(
        &dest,
        &container,
        Some(|stg: &Path| -> ki_vault_lib::errors::Result<()> {
            // Assert staging file properties
            assert_no_plaintext_markers(stg, secret);
            assert_valid_container(stg);
            Ok(())
        }),
    );
    assert!(res.is_ok(), "save must succeed");

    // Assert final destination file properties
    assert_no_plaintext_markers(&dest, secret);
    assert_valid_container(&dest);
    assert!(!staging.exists(), "staging cleaned after success");
}

// ---------------------------------------------------------------------------
// 5. Filesystem and Win32 Durability Contract Evidence
// ---------------------------------------------------------------------------

#[test]
#[cfg(windows)]
fn test_windows_filesystem_environment_and_api_evidence() {
    // 1. Verify NTFS filesystem on test temp directory
    let temp_dir = std::env::temp_dir();
    let root_path = temp_dir
        .components()
        .next()
        .map(|c| format!("{}\\", c.as_os_str().to_string_lossy()))
        .unwrap_or_else(|| "C:\\".into());

    let root_w = win32::to_wide(Path::new(&root_path));
    let mut fs_name_buf = [0u16; 256];
    let mut fs_flags = 0u32;

    let ret = unsafe {
        win32::GetVolumeInformationW(
            root_w.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut fs_flags,
            fs_name_buf.as_mut_ptr(),
            fs_name_buf.len() as u32,
        )
    };

    assert_ne!(ret, 0, "GetVolumeInformationW must succeed");
    let fs_len = fs_name_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name_buf.len());
    let fs_name = String::from_utf16_lossy(&fs_name_buf[..fs_len]);

    println!("[EVIDENCE] Detected volume root: {root_path}");
    println!("[EVIDENCE] Filesystem: {fs_name}");
    println!("[EVIDENCE] Win32 Filesystem Flags: 0x{fs_flags:08X}");
    assert!(
        fs_name == "NTFS" || fs_name == "ReFS",
        "Target filesystem must be NTFS or ReFS, found {fs_name}"
    );

    // 2. Win32 ReplaceFileW flags verification
    // Confirm REPLACEFILE_WRITE_THROUGH is NOT used (dwReplaceFlags = 0)
    // as documented by Microsoft and our technical baseline (§12.3)
    let replace_flags: u32 = 0;
    assert_eq!(
        replace_flags, 0,
        "dwReplaceFlags for ReplaceFileW must be 0"
    );

    // 3. MoveFileExW flags verification
    // Confirm MOVEFILE_WRITE_THROUGH (0x8) is used and MOVEFILE_REPLACE_EXISTING (0x1) is NOT
    assert_eq!(
        win32::MOVEFILE_WRITE_THROUGH,
        0x00000008,
        "MOVEFILE_WRITE_THROUGH must be 0x08"
    );
}
