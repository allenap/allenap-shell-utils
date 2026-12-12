//! Find processes running code that has since been replaced on disk.
//!
//! Upgrades leave processes running code that has since been replaced on disk:
//! package managers write the new file elsewhere and rename it into place, or
//! unlink the old one, and a running process keeps the original inode. Such a
//! process wants restarting to pick up the new code.
//!
//! This looks at the executable memory mappings of each process – its main
//! executable and the shared libraries it has loaded – and reports processes
//! for which any of those files no longer exists on disk.
//!
//! Mappings of deleted files that are not the result of upgrades – shared
//! memory, JIT code, and libraries unpacked into temporary directories – are
//! ignored by path prefix.

// spell-checker: ignore cgroup memfd SYSV pidinfo listallpids nlink MAXCOMLEN

use std::path;

#[derive(Debug)]
pub struct StaleProcess {
    pub pid: u32,
    pub command: String,
    /// The systemd unit, on Linux, if there is one.
    pub unit: Option<String>,
    /// Files that are mapped executable but which have been deleted.
    pub files: Vec<path::PathBuf>,
}

#[derive(Debug, Default)]
pub struct Scan {
    pub stale: Vec<StaleProcess>,
    /// Processes that could not be inspected, typically for lack of privilege.
    pub inaccessible: usize,
}

impl StaleProcess {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "pid": self.pid,
            "command": self.command,
            "unit": self.unit,
            "files": self.files,
        })
    }
}

#[cfg(target_os = "linux")]
pub use linux::scan;

#[cfg(target_os = "macos")]
pub use macos::scan;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn scan(_all_namespaces: bool) -> anyhow::Result<Scan> {
    Err(anyhow::anyhow!("Not supported on this platform"))
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{ffi, fs, io, os::unix::ffi::OsStrExt, path};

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

    /// Scan for stale processes. Unless `all_namespaces` is set, only consider
    /// processes in the same mount namespace as this one, i.e. that see the
    /// same filesystem. Those in containers, for example, will be ignored.
    pub fn scan(all_namespaces: bool) -> Result<Scan> {
        let namespace = fs::read_link("/proc/self/ns/mnt")
            .context("Could not read mount namespace from /proc/self/ns/mnt")?;
        let mut scan = Scan::default();
        let mut pids: Vec<u32> = fs::read_dir("/proc")
            .context("Could not list /proc")?
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        pids.sort_unstable();
        for pid in pids {
            let proc = path::PathBuf::from(format!("/proc/{pid}"));
            let result = (|| -> io::Result<Option<StaleProcess>> {
                if !all_namespaces && fs::read_link(proc.join("ns/mnt"))? != namespace {
                    return Ok(None);
                }
                let files = stale_files(&fs::read(proc.join("maps"))?);
                if files.is_empty() {
                    return Ok(None);
                }
                let command = fs::read_to_string(proc.join("comm"))?;
                let unit = fs::read_to_string(proc.join("cgroup"))
                    .ok()
                    .and_then(|cgroup| unit(&cgroup));
                Ok(Some(StaleProcess {
                    pid,
                    command: command.trim_end().to_owned(),
                    unit,
                    files,
                }))
            })();
            match result {
                Ok(Some(process)) => scan.stale.push(process),
                Ok(None) => {}
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => scan.inaccessible += 1,
                // Process went away, or is a kernel thread, or something else
                // we can't do anything about. Skip it.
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
    fn stale_files(maps: &[u8]) -> Vec<path::PathBuf> {
        let mut files: Vec<path::PathBuf> = maps
            .split(|&b| b == b'\n')
            .filter_map(|line| {
                // Fields are: address, perms, offset, dev, inode, pathname.
                let mut fields = line.splitn(6, |&b| b == b' ');
                let perms = fields.nth(1)?;
                let pathname = fields.nth(3)?.trim_ascii_start();
                let pathname = pathname.strip_suffix(DELETED)?;
                (perms.get(2) == Some(&b'x')
                    && pathname.starts_with(b"/")
                    && !IGNORE.iter().any(|prefix| pathname.starts_with(prefix)))
                .then(|| ffi::OsStr::from_bytes(pathname).into())
            })
            .collect();
        files.sort();
        files.dedup();
        files
    }

    /// Find the systemd unit from the contents of `/proc/PID/cgroup`, in the
    /// same way as `ps -o unit`, i.e. the first non-slice component of the
    /// systemd cgroup path.
    fn unit(cgroup: &str) -> Option<String> {
        let path = cgroup.lines().find_map(|line| {
            line.strip_prefix("0::")
                .or_else(|| line.split_once(":name=systemd:").map(|(_, path)| path))
        })?;
        path.split('/')
            .find(|component| !component.is_empty() && !component.ends_with(".slice"))
            .map(str::to_owned)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn stale_files_finds_deleted_executable_mappings() {
            let maps = concat!(
                "55d0c0000000-55d0c0001000 r--p 00000000 08:01 100 /usr/bin/foo (deleted)\n",
                "55d0c0001000-55d0c0002000 r-xp 00001000 08:01 100 /usr/bin/foo (deleted)\n",
                "7f0000000000-7f0000001000 r-xp 00000000 08:01 200                        /usr/lib/libbar.so (deleted)\n",
                "7f0000001000-7f0000002000 r-xp 00000000 08:01 201 /usr/lib/libbaz.so\n",
                "7f0000002000-7f0000003000 r--p 00000000 08:01 202 /usr/lib/locale (deleted)\n",
                "7f0000003000-7f0000004000 r-xp 00000000 00:01 203 /memfd:jit (deleted)\n",
                "7f0000004000-7f0000005000 rw-s 00000000 00:05 204 /dev/shm/thing (deleted)\n",
                "7f0000005000-7f0000006000 r-xp 00000000 00:05 205 /tmp/jna123.so (deleted)\n",
                "7f0000006000-7f0000007000 r-xp 00000000 08:01 206 /home/me/my prog (deleted)\n",
                "7ffd00000000-7ffd00001000 r-xp 00000000 00:00 0 [vdso]\n",
                "7ffd00001000-7ffd00002000 rw-p 00000000 00:00 0\n",
            );
            assert_eq!(
                stale_files(maps.as_bytes()),
                vec![
                    path::PathBuf::from("/home/me/my prog"),
                    path::PathBuf::from("/usr/bin/foo"),
                    path::PathBuf::from("/usr/lib/libbar.so"),
                ]
            );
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
            assert_eq!(unit("0::/\n"), None);
        }

        #[test]
        fn unit_from_cgroup_v1() {
            assert_eq!(
                unit("12:cpu:/foo\n1:name=systemd:/system.slice/ssh.service\n"),
                Some("ssh.service".into())
            );
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{ffi, io, mem, os::unix::fs::MetadataExt as _, path};

    use anyhow::Result;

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

    /// From `<sys/proc_info.h>`: like `PROC_PIDREGIONPATHINFO` but only reports
    /// regions backed by a vnode, i.e. a file.
    const PROC_PIDREGIONPATHINFO2: libc::c_int = 22;

    const VM_PROT_EXECUTE: u32 = 0x04;

    /// `struct proc_regioninfo` from `<sys/proc_info.h>`.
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

    /// `struct vinfo_stat` from `<sys/proc_info.h>`.
    #[repr(C)]
    struct VInfoStat {
        vst_dev: u32,
        vst_mode: u16,
        vst_nlink: u16,
        vst_ino: u64,
        vst_uid: libc::uid_t,
        vst_gid: libc::gid_t,
        vst_atime: i64,
        vst_atimensec: i64,
        vst_mtime: i64,
        vst_mtimensec: i64,
        vst_ctime: i64,
        vst_ctimensec: i64,
        vst_birthtime: i64,
        vst_birthtimensec: i64,
        vst_size: libc::off_t,
        vst_blocks: i64,
        vst_blksize: i32,
        vst_flags: u32,
        vst_gen: u32,
        vst_rdev: u32,
        vst_qspare: [i64; 2],
    }

    /// `struct proc_regionwithpathinfo` from `<sys/proc_info.h>`, with `struct
    /// vnode_info_path` and `struct vnode_info` inlined.
    #[repr(C)]
    struct ProcRegionWithPathInfo {
        prp_prinfo: ProcRegionInfo,
        vi_stat: VInfoStat,
        vi_type: libc::c_int,
        vi_pad: libc::c_int,
        vi_fsid: [i32; 2],
        vip_path: [libc::c_char; libc::PATH_MAX as usize],
    }

    /// Scan for stale processes. There are no mount namespaces on macOS so
    /// `all_namespaces` has no effect.
    pub fn scan(_all_namespaces: bool) -> Result<Scan> {
        let mut scan = Scan::default();
        for pid in pids()? {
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
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pids: Vec<libc::pid_t> = vec![0; count as usize + 64];
        let size = (pids.len() * mem::size_of::<libc::pid_t>()) as libc::c_int;
        let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        pids.truncate(count as usize);
        pids.retain(|&pid| pid > 0); // Skip `kernel_task`.
        pids.sort_unstable();
        Ok(pids)
    }

    fn name(pid: libc::pid_t) -> String {
        let mut buffer = [0u8; 256];
        let len = unsafe { libc::proc_name(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
        String::from_utf8_lossy(&buffer[..len.max(0) as usize]).into_owned()
    }

    /// Walk the file-backed memory regions of the given process, returning
    /// files that are mapped executable but which have been deleted, or
    /// replaced by a different file.
    fn stale_files(pid: libc::pid_t) -> io::Result<Vec<path::PathBuf>> {
        let mut files = Vec::new();
        let mut address: u64 = 0;
        loop {
            let mut info: mem::MaybeUninit<ProcRegionWithPathInfo> = mem::MaybeUninit::zeroed();
            let size = mem::size_of::<ProcRegionWithPathInfo>() as libc::c_int;
            let len = unsafe {
                libc::proc_pidinfo(
                    pid,
                    PROC_PIDREGIONPATHINFO2,
                    address,
                    info.as_mut_ptr().cast(),
                    size,
                )
            };
            if len != size {
                let err = io::Error::last_os_error();
                if address == 0 && len <= 0 {
                    return Err(err); // Could not inspect the process at all.
                }
                break; // No more regions.
            }
            let info = unsafe { info.assume_init() };
            address = info.prp_prinfo.pri_address + info.prp_prinfo.pri_size;
            if info.prp_prinfo.pri_protection & VM_PROT_EXECUTE == 0 {
                continue;
            }
            let path = unsafe { ffi::CStr::from_ptr(info.vip_path.as_ptr()) };
            let path = path::PathBuf::from(&*path.to_string_lossy());
            if IGNORE.iter().any(|prefix| path.starts_with(prefix)) {
                continue;
            }
            // The file is stale if it has been unlinked, or if its path now
            // refers to a different file.
            let stale = info.vi_stat.vst_nlink == 0
                || match path.metadata() {
                    Ok(meta) => {
                        meta.dev() != info.vi_stat.vst_dev as u64
                            || meta.ino() != info.vi_stat.vst_ino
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
