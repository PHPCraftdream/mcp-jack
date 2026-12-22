use std::fs;

use super::Sandbox;
use crate::commands::files::{self, path_ok, read_private, Secret};
use crate::commands::output::Fail;

#[test]
fn creates_reads_and_never_overwrites() {
    let sandbox = Sandbox::new();
    let (first, second) = (sandbox.path("first"), sandbox.path("second"));
    files::create([(first.as_str(), b"one".as_slice()), (&second, b"two")]).unwrap();
    assert_eq!(&*read_private(&first, 3).unwrap(), b"one");
    assert_eq!(read_private(&first, 2).unwrap_err(), Fail::Config);
    assert!(read_private(&sandbox.path("absent"), 3).is_err());
    assert!(files::create([(first.as_str(), b"new".as_slice())]).is_err());
    assert_eq!(fs::read(&first).unwrap(), b"one");
}

#[test]
fn a_failed_reservation_leaves_nothing_of_its_own() {
    let sandbox = Sandbox::new();
    let (fresh, taken) = (sandbox.path("fresh"), sandbox.path("taken"));
    fs::write(&taken, b"kept").unwrap();
    assert!(files::create([(fresh.as_str(), b"a".as_slice()), (&taken, b"b")]).is_err());
    assert!(!sandbox.0.join("fresh").exists());
    assert_eq!(fs::read(&taken).unwrap(), b"kept");
    let same = sandbox.path("same");
    assert!(files::create([(same.as_str(), b"a".as_slice()), (&same, b"b")]).is_err());
    assert!(!sandbox.0.join("same").exists());
}

#[test]
fn a_directory_is_not_a_private_file() {
    let sandbox = Sandbox::new();
    assert!(read_private(&sandbox.path(""), 16).is_err());
    fs::create_dir(sandbox.0.join("directory")).unwrap();
    assert!(read_private(&sandbox.path("directory"), 4096).is_err());
}

#[test]
fn secrets_have_no_debug_form() {
    let secret = Secret::new(b"very secret".to_vec());
    assert_eq!(format!("{secret:?}"), "Secret(..)");
}

#[test]
fn a_new_key_must_differ_from_both_known_keys() {
    let connection_kid = crate::user_key::ClientSigningKey::from_seed(&[1; 32]).unwrap();
    let sandbox = Sandbox::new();
    let key_file = sandbox.path("key");
    files::create([(key_file.as_str(), [1u8; 32].as_slice())]).unwrap();
    let server = crate::user_key::ClientSigningKey::from_seed(&[2; 32]).unwrap();
    let document = serde_json::json!({
        "version": 1, "endpoint": "https://mcp.test/mcp", "aud": "a",
        "server_public_key": crate::encoding::encode_b64url(&server.public_key()),
        "server_kid": server.kid(), "key_file": key_file, "key_format": "raw-seed",
        "call_timeout_ms": 1000,
    });
    let config = sandbox.path("config");
    files::create([(config.as_str(), document.to_string().as_bytes())]).unwrap();
    let connection = crate::commands::remote::Connection::load(&config).unwrap();
    use crate::commands::remote::identity::distinct;
    assert_eq!(
        distinct(&connection, connection_kid.kid()),
        Err(Fail::Config)
    );
    assert_eq!(distinct(&connection, server.kid()), Err(Fail::Config));
    assert_eq!(distinct(&connection, "other"), Ok(()));
}

#[cfg(unix)]
mod posix {
    use std::os::unix::fs::{symlink, PermissionsExt};

    use super::*;

    fn chmod(path: impl AsRef<std::path::Path>, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn modes_are_exact() {
        let sandbox = Sandbox::new();
        let file = sandbox.path("file");
        files::create([(file.as_str(), b"x".as_slice())]).unwrap();
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        for mode in [0o400, 0o640, 0o604, 0o700] {
            chmod(&file, mode);
            assert!(read_private(&file, 16).is_err(), "{mode:o}");
        }
        chmod(&file, 0o600);
        assert!(read_private(&file, 16).is_ok());
        for mode in [0o500, 0o750, 0o755, 0o770] {
            chmod(&sandbox.0, mode);
            assert!(read_private(&file, 16).is_err(), "{mode:o}");
            assert!(
                files::create([(sandbox.path("other").as_str(), b"x".as_slice())]).is_err(),
                "{mode:o}"
            );
        }
        chmod(&sandbox.0, 0o700);
    }

    #[test]
    fn links_and_writable_ancestors_are_refused() {
        let sandbox = Sandbox::new();
        let file = sandbox.path("file");
        files::create([(file.as_str(), b"x".as_slice())]).unwrap();
        symlink(&file, sandbox.0.join("link")).unwrap();
        assert!(read_private(&sandbox.path("link"), 16).is_err());
        assert!(files::create([(sandbox.path("link").as_str(), b"y".as_slice())]).is_err());

        let middle = sandbox.0.join("middle");
        let leaf = middle.join("leaf");
        fs::create_dir(&middle).unwrap();
        fs::create_dir(&leaf).unwrap();
        chmod(&leaf, 0o700);
        let target = leaf.join("file").to_str().unwrap().to_owned();
        chmod(&middle, 0o700);
        files::create([(target.as_str(), b"x".as_slice())]).unwrap();
        symlink(&middle, sandbox.0.join("alias")).unwrap();
        assert!(read_private(&sandbox.path("alias/leaf/file"), 16).is_err());
        for mode in [0o720, 0o702, 0o777, 0o1777] {
            // Sticky excuses only a directory of root, not one of this user.
            chmod(&middle, mode);
            let user_is_root = rustix::process::geteuid().is_root();
            let excused = user_is_root && mode == 0o1777;
            assert_eq!(read_private(&target, 16).is_ok(), excused, "{mode:o}");
        }
        chmod(&middle, 0o700);
    }

    #[test]
    fn paths_are_normalized() {
        for good in ["/a", "/a/b.c", "/a/..b", "/a b/c", "/a\\b"] {
            assert!(path_ok(good), "{good}");
        }
        for bad in [
            "", "/", "a", "./a", "/a/", "//a", "/a//b", "/a/.", "/a/../b",
        ] {
            assert!(!path_ok(bad), "{bad}");
        }
        assert!(path_ok(&format!("/{}", "a".repeat(4095))));
        assert!(!path_ok(&format!("/{}", "a".repeat(4096))));
    }
}

#[cfg(windows)]
mod windows {
    use super::*;

    #[test]
    fn paths_are_drive_paths() {
        for good in [r"C:\a", r"z:\a\b.c", r"C:\CONSOLE", r"C:\COM0", r"C:\a b\c"] {
            assert!(path_ok(good), "{good}");
        }
        for bad in [
            r"C:\",
            r"C:a",
            r"\a",
            "C:/a",
            r"C:\a\",
            r"C:\\a",
            r"C:\a\.",
            r"C:\a\..\b",
            r"C:\a.",
            r"C:\a ",
            r"C:\a:b",
            r"C:\a*b",
            r"C:\a?b",
            "C:\\a\"b",
            r"C:\a<b",
            r"C:\a>b",
            r"C:\a|b",
            "C:\\a/b",
            "C:\\a\u{1}b",
            r"C:\NUL",
            r"C:\nul.txt",
            r"C:\Con\b",
            r"C:\PRN",
            r"C:\AUX.a.b",
            r"C:\com1",
            r"C:\LPT9.log",
            r"\\server\share\a",
            r"\\?\C:\a",
            r"\\.\pipe\a",
        ] {
            assert!(!path_ok(bad), "{bad}");
        }
    }

    #[test]
    fn a_reparse_point_is_not_read() {
        let sandbox = Sandbox::new();
        let target = sandbox.path("target");
        files::create([(target.as_str(), b"x".as_slice())]).unwrap();
        if let Err(error) = std::os::windows::fs::symlink_file(&target, sandbox.0.join("link")) {
            // Without the symlink privilege there is nothing to check.
            assert_eq!(error.raw_os_error(), Some(1314), "{error}");
            assert_ne!(
                std::env::var("JACK_REQUIRE_SYMLINKS").as_deref(),
                Ok("1"),
                "{error}"
            );
            return;
        }
        assert!(read_private(&sandbox.path("link"), 16).is_err());
    }
}
