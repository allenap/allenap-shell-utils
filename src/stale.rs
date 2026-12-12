//! Find processes running code that has since been replaced on disk.
//!
//! Upgrades leave processes running code that has since been replaced on disk:
//! package managers write the new file elsewhere and rename it into place, or
//! unlink the old one, and a running process keeps the original inode. Such a
//! process wants restarting to pick up the new code.
//!
//! This looks at the executable memory mappings of each process – its main
//! executable and the shared libraries it has loaded – and reports processes
//! for which any of those files has been deleted or replaced.
//!
//! Mappings of deleted files that are not the result of upgrades – shared
//! memory, JIT code, and libraries unpacked into temporary directories – are
//! ignored by path prefix.
//!
//! Not detected: files rewritten in place (same inode), and upgrades that leave
//! the old version on disk at its old path, e.g. Homebrew before `brew cleanup`
//! or Nix before garbage collection.

// spell-checker: ignore cgroup memfd SYSV pidinfo listallpids nlink vnode

use std::{
    io::{self, Write},
    path,
};

#[derive(Debug)]
pub struct StaleProcess {
    pub pid: u32,
    pub command: String,
    /// The systemd unit, on Linux, if there is one.
    pub unit: Option<String>,
    /// Files that are mapped executable but which have been deleted or
    /// replaced. Never empty.
    pub files: Vec<path::PathBuf>,
}

#[derive(Debug, Default)]
pub struct Scan {
    pub stale: Vec<StaleProcess>,
    /// Processes that could not be inspected for lack of permission.
    pub inaccessible: usize,
}

impl Scan {
    /// Write the stale processes as text or as JSON, one object per line. Text
    /// output escapes control characters, and JSON output replaces non-UTF-8
    /// bytes in paths, so neither is a perfectly faithful representation.
    pub fn write(&self, out: &mut impl Write, verbose: bool, json: bool) -> io::Result<()> {
        for process in &self.stale {
            if json {
                serde_json::to_writer(&mut *out, &process.to_json())?;
                writeln!(out)?;
            } else {
                write!(out, "{} {}", process.pid, escape(&process.command))?;
                if let Some(unit) = &process.unit {
                    write!(out, " ({})", escape(unit))?;
                }
                if verbose {
                    writeln!(out)?;
                    for file in &process.files {
                        writeln!(out, "    {}", escape(&file.to_string_lossy()))?;
                    }
                } else {
                    let (first, rest) = process.files.split_first().expect("no stale files");
                    write!(out, ": {}", escape(&first.to_string_lossy()))?;
                    match rest.len() {
                        0 => writeln!(out)?,
                        n => writeln!(out, " (+{n} more)")?,
                    }
                }
            }
        }
        out.flush()
    }
}

impl StaleProcess {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "pid": self.pid,
            "command": self.command,
            "unit": self.unit,
            "files": self.files.iter().map(|file| file.to_string_lossy()).collect::<Vec<_>>(),
        })
    }
}

/// Escape control characters, e.g. newlines, so that output stays one line
/// per record.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(target_os = "linux")]
pub use linux::scan;

#[cfg(target_os = "macos")]
pub use macos::scan;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn scan(_containers: bool) -> anyhow::Result<Scan> {
    Err(anyhow::anyhow!("Not supported on this platform"))
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{ffi, fs, io, os::unix::ffi::OsStrExt as _, os::unix::fs::MetadataExt as _, path};

    use anyhow::{Context as _, Result};

    use super::{Scan, StaleProcess};

    /// Deleted files under these prefixes are not the result of upgrades.
    const IGNORE: &[&[u8]] = &[
        b"/memfd:", // Anonymous files, e.g. for JIT code.
        b"/dev/",   // Including `/dev/shm` and `/dev/zero`.
        b"/SYSV",   // System V shared memory.
        b"/run/",
        b"/tmp/",
        b"/var/tmp/",
    ];

    const DELETED: &[u8] = b" (deleted)";

    /// Unit types that a process can belong to, as far as `sd_pid_get_unit` is
    /// concerned; slices are skipped over.
    const UNIT_SUFFIXES: &[&str] = &[
        ".service",
        ".scope",
        ".socket",
        ".mount",
        ".swap",
        ".device",
        ".target",
        ".timer",
        ".path",
        ".automount",
    ];

    /// Scan for stale processes. Unless `containers` is set, only consider
    /// processes with the same root directory as this one, i.e. those that see
    /// the same filesystem; those in containers, for example, are ignored.
    ///
    /// This compares root directories rather than mount namespaces because
    /// systemd puts sandboxed services – e.g. `systemd-resolved` – into their
    /// own mount namespaces, yet they run code from the host's filesystem.
    pub fn scan(containers: bool) -> Result<Scan> {
        let root = fs::metadata("/").context("Could not stat /")?;
        let root = (root.dev(), root.ino());
        let mut scan = Scan::default();
        let mut pids: Vec<u32> = fs::read_dir("/proc")
            .context("Could not list /proc")?
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        pids.sort_unstable();
        for pid in pids {
            let proc = path::PathBuf::from(format!("/proc/{pid}"));
            let proc_root = proc.join("root");
            let result = (|| -> io::Result<Option<StaleProcess>> {
                // Note the start time, to tell if the PID is reused while we
                // look at it. Skip kernel threads: they map no files, and they
                // would be counted as inaccessible when not run as root.
                let Some((start, kernel_thread)) = parse_stat(&fs::read(proc.join("stat"))?) else {
                    return Ok(None);
                };
                if kernel_thread {
                    return Ok(None);
                }
                if !containers {
                    let meta = fs::metadata(&proc_root)?;
                    if (meta.dev(), meta.ino()) != root {
                        return Ok(None);
                    }
                }
                let maps = fs::read(proc.join("maps"))?;
                // The kernel writes paths in `maps` relative to the reader's
                // root, i.e. ours, but for a process in another mount namespace
                // – a container, say – they make sense only from its root, so
                // look in both places.
                let exists = |path: &path::Path, inode: u64| {
                    let in_root = proc_root.join(path.strip_prefix("/").unwrap_or(path));
                    [path, &in_root]
                        .iter()
                        .any(|path| fs::metadata(path).is_ok_and(|meta| meta.ino() == inode))
                };
                let files = stale_files(&maps, exists);
                if files.is_empty() {
                    return Ok(None);
                }
                // From here on the process is known to be stale, so do not let
                // errors cause it to be dropped.
                let command = fs::read(proc.join("comm"))
                    .map(|comm| String::from_utf8_lossy(comm.trim_ascii_end()).into_owned())
                    .unwrap_or_else(|_| "?".into());
                let unit = fs::read_to_string(proc.join("cgroup"))
                    .ok()
                    .and_then(|cgroup| unit(&cgroup));
                // If the process has gone, or its PID has been reused, then the
                // name and unit may belong to some other process. In any case,
                // there's nothing stale left to report.
                let now = fs::read(proc.join("stat")).ok();
                if now.as_deref().and_then(parse_stat).map(|(start, _)| start) != Some(start) {
                    return Ok(None);
                }
                Ok(Some(StaleProcess {
                    pid,
                    command,
                    unit,
                    files,
                }))
            })();
            match result {
                Ok(Some(process)) => scan.stale.push(process),
                Ok(None) => {}
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => scan.inaccessible += 1,
                // Process went away, or something else we can't do anything
                // about. Skip it.
                Err(_) => {}
            }
        }
        Ok(scan)
    }

    /// Find deleted files that are mapped executable, from the contents of
    /// `/proc/PID/maps`. Lines look like:
    ///
    /// ```text
    /// 7f3c1a000000-7f3c1a022000 r-xp 00028000 08:01 1234 /usr/lib/libc.so.6 (deleted)
    /// ```
    ///
    /// The kernel marks a deleted file by appending " (deleted)", but a file
    /// could also be named that way. `exists(path, inode)` should return true
    /// if a file exists at `path` with the given inode, in which case the
    /// mapping is not stale.
    fn stale_files(maps: &[u8], exists: impl Fn(&path::Path, u64) -> bool) -> Vec<path::PathBuf> {
        let mut files: Vec<path::PathBuf> = maps
            .split(|&b| b == b'\n')
            .filter_map(|line| {
                // Fields are: address, perms, offset, dev, inode, pathname.
                let mut fields = line.splitn(6, |&b| b == b' ');
                let perms = fields.nth(1)?;
                let inode: u64 = std::str::from_utf8(fields.nth(2)?).ok()?.parse().ok()?;
                let pathname = unescape(fields.next()?.trim_ascii_start());
                let stripped = pathname.strip_suffix(DELETED)?;
                (perms.get(2) == Some(&b'x')
                    && stripped.starts_with(b"/")
                    && !IGNORE.iter().any(|prefix| stripped.starts_with(prefix))
                    && !exists(path::Path::new(ffi::OsStr::from_bytes(&pathname)), inode))
                .then(|| ffi::OsStr::from_bytes(stripped).into())
            })
            .collect();
        files.sort();
        files.dedup();
        files
    }

    /// The kernel escapes newlines in `maps` pathnames as `\012`. It does not
    /// escape backslashes, so a name containing a literal `\012` is ambiguous;
    /// it's taken to be a newline.
    fn unescape(pathname: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(pathname.len());
        let mut rest = pathname;
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix(b"\\012") {
                out.push(b'\n');
                rest = after;
            } else {
                out.push(rest[0]);
                rest = &rest[1..];
            }
        }
        out
    }

    /// Parse the start time, and whether it's a kernel thread, from the
    /// contents of `/proc/PID/stat`. The command, field 2, is in parentheses
    /// and may contain anything, including spaces and parentheses, so fields
    /// are counted from after the last closing parenthesis.
    fn parse_stat(stat: &[u8]) -> Option<(u64, bool)> {
        const PF_KTHREAD: u32 = 0x00200000;
        let close = stat.iter().rposition(|&b| b == b')')?;
        let fields: Vec<&str> = std::str::from_utf8(&stat[close + 1..])
            .ok()?
            .split_ascii_whitespace()
            .collect();
        // Fields from 3 onwards: `flags` is field 9, `starttime` field 22.
        let flags: u32 = fields.get(9 - 3)?.parse().ok()?;
        let start: u64 = fields.get(22 - 3)?.parse().ok()?;
        Some((start, flags & PF_KTHREAD != 0))
    }

    /// Find the systemd unit from the contents of `/proc/PID/cgroup`, in the
    /// same way as `ps -o unit`, i.e. the first non-slice component of the
    /// systemd cgroup path, if it's a unit name.
    fn unit(cgroup: &str) -> Option<String> {
        let path = cgroup.lines().find_map(|line| {
            line.strip_prefix("0::")
                .or_else(|| line.split_once(":name=systemd:").map(|(_, path)| path))
        })?;
        path.split('/')
            .find(|component| !component.is_empty() && !component.ends_with(".slice"))
            .filter(|component| {
                UNIT_SUFFIXES
                    .iter()
                    .any(|suffix| component.len() > suffix.len() && component.ends_with(suffix))
            })
            .map(str::to_owned)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const MAPS: &str = concat!(
            "55d0c0000000-55d0c0001000 r--p 00000000 08:01 100 /usr/bin/foo (deleted)\n",
            "55d0c0001000-55d0c0002000 r-xp 00001000 08:01 100 /usr/bin/foo (deleted)\n",
            "7f0000000000-7f0000001000 r-xp 00000000 08:01 200                        /usr/lib/libbar.so (deleted)\n",
            "7f0000001000-7f0000002000 r-xp 00000000 08:01 201 /usr/lib/libbaz.so\n",
            "7f0000002000-7f0000003000 r--p 00000000 08:01 202 /usr/lib/locale (deleted)\n",
            "7f0000003000-7f0000004000 r-xp 00000000 00:01 203 /memfd:jit (deleted)\n",
            "7f0000004000-7f0000005000 rw-s 00000000 00:05 204 /dev/shm/thing (deleted)\n",
            "7f0000005000-7f0000006000 r-xp 00000000 00:05 205 /tmp/jna123.so (deleted)\n",
            "7f0000006000-7f0000007000 r-xp 00000000 08:01 206 /home/me/my prog (deleted)\n",
            "7f0000007000-7f0000008000 r-xp 00000000 08:01 207 /opt/new\\012line (deleted)\n",
            "7f0000008000-7f0000009000 r-xp 00000000 08:01 208 /opt/lit (deleted) (deleted)\n",
            "7f0000009000-7f000000a000 r-xp 00000000 08:01 209 /opt/alive (deleted)\n",
            "7ffd00000000-7ffd00001000 r-xp 00000000 00:00 0 [vdso]\n",
            "7ffd00001000-7ffd00002000 rw-p 00000000 00:00 0\n",
        );

        #[test]
        fn stale_files_finds_deleted_executable_mappings() {
            // `/opt/alive (deleted)` is a file that really is called that.
            let exists = |path: &path::Path, inode| path == "/opt/alive (deleted)" && inode == 209;
            assert_eq!(
                stale_files(MAPS.as_bytes(), exists),
                vec![
                    path::PathBuf::from("/home/me/my prog"),
                    path::PathBuf::from("/opt/lit (deleted)"),
                    path::PathBuf::from("/opt/new\nline"),
                    path::PathBuf::from("/usr/bin/foo"),
                    path::PathBuf::from("/usr/lib/libbar.so"),
                ]
            );
        }

        #[test]
        fn stale_files_handles_non_utf8_paths() {
            let maps = b"7f0000000000-7f0000001000 r-xp 00000000 08:01 1 /opt/d\xff (deleted)\n";
            assert_eq!(
                stale_files(maps, |_, _| false),
                vec![path::PathBuf::from(ffi::OsStr::from_bytes(b"/opt/d\xff"))]
            );
        }

        #[test]
        fn parse_stat_finds_start_time_and_kernel_threads() {
            let user = b"1234 (my (odd) prog) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 100";
            assert_eq!(parse_stat(user), Some((98765, false)));
            let kernel = b"2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 3 0 0";
            assert_eq!(parse_stat(kernel), Some((3, true)));
            assert_eq!(parse_stat(b"1 (init) S 0"), None);
        }

        #[test]
        fn unit_from_cgroup_v2() {
            assert_eq!(
                unit("0::/system.slice/containerd.service\n"),
                Some("containerd.service".into())
            );
            assert_eq!(
                unit("0::/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service\n"),
                Some("user@1000.service".into())
            );
            assert_eq!(unit("0::/init.scope\n"), Some("init.scope".into()));
            assert_eq!(unit("0::/\n"), None);
        }

        #[test]
        fn unit_from_cgroup_v1() {
            assert_eq!(
                unit("12:cpu:/foo\n1:name=systemd:/system.slice/ssh.service\n"),
                Some("ssh.service".into())
            );
        }

        #[test]
        fn unit_ignores_non_systemd_cgroups() {
            assert_eq!(unit("0::/docker/0123456789abcdef\n"), None);
            assert_eq!(unit("0::/.service\n"), None);
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{
        ffi, fs, io, mem, os::unix::ffi::OsStrExt as _, os::unix::fs::MetadataExt as _, path,
    };

    use anyhow::{Context as _, Result};

    use super::{Scan, StaleProcess};

    /// Deleted files under these prefixes are not the result of upgrades.
    const IGNORE: &[&str] = &[
        "/private/tmp/",
        "/private/var/folders/", // Per-user temporary directories.
        "/private/var/tmp/",
        "/tmp/",
        "/var/folders/",
        "/var/tmp/",
    ];

    const VM_PROT_EXECUTE: u32 = 0x04;

    /// `struct proc_regioninfo` from `<sys/proc_info.h>`. This is the only
    /// structure not defined by the `libc` crate.
    #[repr(C)]
    struct ProcRegionInfo {
        pri_protection: u32,
        pri_max_protection: u32,
        pri_inheritance: u32,
        pri_flags: u32,
        pri_offset: u64,
        pri_behavior: u32,
        pri_user_wired_count: u32,
        pri_user_tag: u32,
        pri_pages_resident: u32,
        pri_pages_shared_now_private: u32,
        pri_pages_swapped_out: u32,
        pri_pages_dirtied: u32,
        pri_ref_count: u32,
        pri_shadow_depth: u32,
        pri_share_mode: u32,
        pri_private_pages_resident: u32,
        pri_shared_pages_resident: u32,
        pri_obj_id: u32,
        pri_depth: u32,
        pri_address: u64,
        pri_size: u64,
    }

    /// `struct proc_regionwithpathinfo` from `<sys/proc_info.h>`.
    #[repr(C)]
    struct ProcRegionWithPathInfo {
        prp_prinfo: ProcRegionInfo,
        prp_vip: libc::vnode_info_path,
    }

    // Sizes from the C compiler, i.e. `sizeof(struct proc_regioninfo)`, etc.
    const _: () = assert!(mem::size_of::<ProcRegionInfo>() == 96);
    const _: () = assert!(mem::size_of::<ProcRegionWithPathInfo>() == 1272);

    /// A structure that `proc_pidinfo` fills for a particular flavour.
    ///
    /// # Safety
    ///
    /// `FLAVOR` must be a `proc_pidinfo` flavour that fills exactly this
    /// structure, which must be `#[repr(C)]` and valid when zeroed.
    unsafe trait PidInfo: Sized {
        const FLAVOR: libc::c_int;
    }

    // SAFETY: `PROC_PIDREGIONPATHINFO2` fills `struct proc_regionwithpathinfo`.
    // It's like `PROC_PIDREGIONPATHINFO` but only reports regions backed by a
    // vnode, i.e. a file. It's not in the SDK's headers but it is in xnu's.
    unsafe impl PidInfo for ProcRegionWithPathInfo {
        const FLAVOR: libc::c_int = 22; // `PROC_PIDREGIONPATHINFO2`.
    }

    fn pidinfo<T: PidInfo>(pid: libc::pid_t, arg: u64) -> io::Result<T> {
        let mut info = mem::MaybeUninit::<T>::zeroed();
        let size = mem::size_of::<T>() as libc::c_int;
        // SAFETY: `info` is writable for `size` bytes.
        let len =
            unsafe { libc::proc_pidinfo(pid, T::FLAVOR, arg, info.as_mut_ptr().cast(), size) };
        if len == size {
            // SAFETY: `PidInfo` guarantees that zeroed, or filled, is valid.
            Ok(unsafe { info.assume_init() })
        } else if len <= 0 {
            Err(io::Error::last_os_error())
        } else {
            Err(io::Error::other(format!(
                "proc_pidinfo: expected {size} bytes, got {len}"
            )))
        }
    }

    /// Scan for stale processes. There are no containers on macOS so
    /// `containers` has no effect.
    pub fn scan(_containers: bool) -> Result<Scan> {
        let mut scan = Scan::default();
        for pid in pids().context("Could not list processes")? {
            match stale_files(pid) {
                Ok(files) if files.is_empty() => {}
                Ok(files) => scan.stale.push(StaleProcess {
                    pid: pid as u32,
                    command: name(pid),
                    unit: None,
                    files,
                }),
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => scan.inaccessible += 1,
                // Process went away, probably. Skip it.
                Err(_) => {}
            }
        }
        Ok(scan)
    }

    fn pids() -> io::Result<Vec<libc::pid_t>> {
        // Ask how many processes there are, then leave room for more.
        // SAFETY: A null buffer asks only for the count.
        // It returns 0, not -1, on failure; there's always at least `launchd`.
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if count <= 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pids: Vec<libc::pid_t> = vec![0; count as usize + 64];
        let size = mem::size_of_val(pids.as_slice()) as libc::c_int;
        // SAFETY: `pids` is writable for `size` bytes.
        let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) };
        if count <= 0 {
            return Err(io::Error::last_os_error());
        }
        pids.truncate(count as usize);
        pids.retain(|&pid| pid > 0); // Skip `kernel_task`.
        pids.sort_unstable();
        Ok(pids)
    }

    fn name(pid: libc::pid_t) -> String {
        let mut buffer = [0u8; 256];
        // SAFETY: `buffer` is writable for its length.
        let len = unsafe { libc::proc_name(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
        match len {
            ..=0 => "?".into(),
            len => String::from_utf8_lossy(&buffer[..len as usize]).into_owned(),
        }
    }

    /// Walk the file-backed memory regions of the given process, returning
    /// files that are mapped executable but which have been deleted, or
    /// replaced by a different file.
    fn stale_files(pid: libc::pid_t) -> io::Result<Vec<path::PathBuf>> {
        let mut files = Vec::new();
        let mut address: u64 = 0;
        loop {
            let info = match pidinfo::<ProcRegionWithPathInfo>(pid, address) {
                Ok(info) => info,
                Err(err) if matches!(err.raw_os_error(), Some(libc::EPERM | libc::ESRCH)) => {
                    return Err(err);
                }
                // There are no more file-backed regions. The kernel also fails
                // this way if it cannot get the vnode for the next region, but
                // a mapping holds a reference to its vnode so that should only
                // happen if, say, the volume is being forcibly unmounted. It's
                // not worth handling: skipping a region at a time to get past
                // the bad one makes the walk quadratic, because the kernel
                // scans forward for the next file-backed region on each call.
                Err(_) => break,
            };
            let region = &info.prp_prinfo;
            address = region.pri_address + region.pri_size;
            if region.pri_protection & VM_PROT_EXECUTE == 0 {
                continue;
            }
            let path: Vec<u8> = info
                .prp_vip
                .vip_path
                .as_flattened()
                .iter()
                .map(|&c| c as u8)
                .take_while(|&b| b != 0)
                .collect();
            // The kernel zeroes `vi_stat` if it cannot stat the vnode; then we
            // can rely only on what's at `path` now.
            let stat = &info.prp_vip.vip_vi.vi_stat;
            let have_stat = stat.vst_dev != 0 || stat.vst_ino != 0;
            if path.is_empty() {
                // The kernel may be unable to find a path for an unlinked file,
                // but it's still stale. Report it, even though we cannot tell
                // whether it was somewhere that should be ignored.
                if have_stat && stat.vst_nlink == 0 {
                    files.push(path::PathBuf::from(format!(
                        "(deleted file; device {}, inode {})",
                        stat.vst_dev, stat.vst_ino
                    )));
                }
                continue;
            }
            let path = path::PathBuf::from(ffi::OsStr::from_bytes(&path));
            if IGNORE.iter().any(|prefix| path.starts_with(prefix)) {
                continue;
            }
            // The file is stale if it has been unlinked, or if its path now
            // refers to a different file, or to nothing.
            let stale = (have_stat && stat.vst_nlink == 0)
                || match fs::metadata(&path) {
                    // `dev_t` is `i32`, so compare as `u32` to avoid sign
                    // extension.
                    Ok(meta) => {
                        have_stat
                            && (meta.dev() as u32 != stat.vst_dev || meta.ino() != stat.vst_ino)
                    }
                    Err(err) => err.kind() == io::ErrorKind::NotFound,
                };
            if stale {
                files.push(path);
            }
        }
        files.sort();
        files.dedup();
        Ok(files)
    }
}
