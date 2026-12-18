use std::fs;
use std::path::Path;

use super::StorageError;

#[cfg(target_os = "linux")]
#[link(name = "c")]
extern "C" {
    fn umask(mask: u32) -> u32;
}

#[cfg(target_os = "macos")]
#[link(name = "System")]
extern "C" {
    fn umask(mask: u16) -> u16;
}

pub(super) fn prepare_default_storage(database_path: &Path) -> Result<(), StorageError> {
    set_private_creation_mask();

    let parent = database_path.parent().ok_or_else(|| {
        StorageError::InvalidValue("default database path has no parent directory".to_string())
    })?;
    fs::create_dir_all(parent)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let metadata = fs::symlink_metadata(parent)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(StorageError::InvalidValue(
                "default database directory must be a real directory, not a symlink".to_string(),
            ));
        }
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        secure_database_file(database_path)?;
    }

    Ok(())
}

pub(super) fn secure_database_file(database_path: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        match fs::symlink_metadata(database_path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(StorageError::InvalidValue(
                    "default database file must not be a symlink".to_string(),
                ));
            }
            Ok(metadata) if metadata.is_file() => {
                fs::set_permissions(database_path, fs::Permissions::from_mode(0o600))?;
            }
            Ok(_) => {
                return Err(StorageError::InvalidValue(
                    "default database path must refer to a regular file".to_string(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }

    #[cfg(not(unix))]
    let _ = database_path;

    Ok(())
}

fn set_private_creation_mask() {
    // The CLI opens storage before it starts collector threads or creates exports.
    // A private mask protects SQLite sidecars, reserve files, and later JSON exports.
    #[cfg(target_os = "linux")]
    unsafe {
        umask(0o077);
    }

    #[cfg(target_os = "macos")]
    unsafe {
        umask(0o077);
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::prepare_default_storage;
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_root() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock should be after the Unix epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "tracefact-private-storage-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn existing_database_and_new_exports_receive_private_modes() {
        let root = test_root();
        let parent = root.join("TraceFact");
        let database = parent.join("tracefact.db");
        fs::create_dir_all(&parent).expect("create test storage directory");
        fs::write(&database, b"database sentinel").expect("create existing database file");
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755))
            .expect("make directory permissive before hardening");
        fs::set_permissions(&database, fs::Permissions::from_mode(0o644))
            .expect("make database permissive before hardening");

        prepare_default_storage(&database).expect("storage path should be hardened");

        assert_eq!(
            fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&database).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let export = root.join("evidence.json");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&export)
            .expect("create export under the private process mask");
        assert_eq!(
            fs::metadata(&export).unwrap().permissions().mode() & 0o777,
            0o600
        );

        fs::remove_dir_all(root).expect("remove test directory");
    }

    #[test]
    fn symlinked_database_is_rejected_without_changing_its_target() {
        let root = test_root();
        let parent = root.join("TraceFact");
        let database = parent.join("tracefact.db");
        let target = root.join("outside.db");
        fs::create_dir_all(&parent).expect("create test storage directory");
        fs::write(&target, b"outside sentinel").expect("create target file");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("set target mode");
        symlink(&target, &database).expect("create database symlink");

        assert!(prepare_default_storage(&database).is_err());
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(fs::read(&target).unwrap(), b"outside sentinel");

        fs::remove_dir_all(root).expect("remove test directory");
    }

    #[test]
    fn symlinked_storage_directory_is_rejected() {
        let root = test_root();
        let outside = root.join("outside");
        let parent = root.join("TraceFact");
        let database = parent.join("tracefact.db");
        fs::create_dir_all(&outside).expect("create outside directory");
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755))
            .expect("set outside directory mode before creating symlink");
        symlink(&outside, &parent).expect("create storage-directory symlink");

        assert!(prepare_default_storage(&database).is_err());
        assert_eq!(
            fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
            0o755
        );

        fs::remove_dir_all(root).expect("remove test directory");
    }
}
