//! The `open(2)` flags the lifecycle files need: never follow a symlink at the last component,
//! never block on a FIFO. The values come from `libc`, since `O_NOFOLLOW` differs by
//! architecture (aarch64 Linux swaps the generic values: a hand-written `0o400_000` there is
//! `O_LARGEFILE`, which is ignored, and symlinks would be followed).

/// `O_NOFOLLOW`.
pub const O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
/// `O_NONBLOCK`.
pub const O_NONBLOCK: i32 = libc::O_NONBLOCK;
/// `ELOOP`: what `open` with [`O_NOFOLLOW`] returns for a symlink.
pub const ELOOP: i32 = libc::ELOOP;

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt as _;

    use super::*;

    #[test]
    fn nofollow_refuses_a_symlink() {
        let dir = std::env::temp_dir().join(format!("fort-oflag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("real"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        let e = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(dir.join("link"))
            .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(ELOOP));
        assert!(
            OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW)
                .open(dir.join("real"))
                .is_ok()
        );
    }
}
