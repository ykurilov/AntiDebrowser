//! Native macOS process inspection via `libSystem` (`proc_listallpids`, `proc_pidpath`,
//! and `sysctl(CTL_KERN, KERN_PROCARGS2, pid)`) — zero `ps` spawning, 100% safe for
//! spaces and Unicode/Cyrillic in executable paths and arguments.

use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Inspected OS process snapshot containing exact executable path and argument vector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub exe_path: PathBuf,
    pub argv: Vec<String>,
}

/// Lists all inspectable processes on the current machine using native OS APIs.
#[cfg(target_os = "macos")]
pub fn list_processes() -> io::Result<Vec<ProcessInfo>> {
    let pids = macos_impl::list_all_pids()?;
    let mut out = Vec::with_capacity(pids.len());
    for pid in pids {
        if pid <= 0 {
            continue;
        }
        if let Some(info) = inspect_process(pid as u32) {
            out.push(info);
        }
    }
    Ok(out)
}

#[cfg(not(target_os = "macos"))]
pub fn list_processes() -> io::Result<Vec<ProcessInfo>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native macOS process listing is only supported on macOS",
    ))
}

/// Inspects a single process by `pid`, returning its exact `exe_path` and `argv`.
/// Returns `None` if the process does not exist or cannot be queried.
#[cfg(target_os = "macos")]
pub fn inspect_process(pid: u32) -> Option<ProcessInfo> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let pid_i32 = pid as libc::c_int;
    let exe_path = macos_impl::pid_path(pid_i32)?;
    let argv = macos_impl::pid_argv(pid_i32).unwrap_or_default();
    Some(ProcessInfo {
        pid,
        exe_path,
        argv,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn inspect_process(_pid: u32) -> Option<ProcessInfo> {
    None
}

/// Finds all running processes whose `argv` contains `--user-data-dir=<abs_path>`
/// (matching canonically so `/var/...` and `/private/var/...` are treated identically).
pub fn find_profile_dir_holders(user_data_dir: &Path) -> io::Result<Vec<ProcessInfo>> {
    let target_dir = canonicalize_or_abs(user_data_dir);
    let processes = list_processes()?;
    Ok(processes
        .into_iter()
        .filter(|proc_info| {
            extract_arg_value(&proc_info.argv, "--user-data-dir")
                .is_some_and(|val| canonicalize_or_abs(Path::new(val)) == target_dir)
        })
        .collect())
}

/// Verifies exact ownership of a Chromium launch by matching the triple:
/// `(canonical exe_path, --remote-debugging-port=<debug_port>, --user-data-dir=<canonical abs_path>)`.
///
/// Prefers the main browser process (no `--type=` switch) when multiple processes match.
pub fn verify_launch_owner(
    binary_path: &Path,
    debug_port: u16,
    user_data_dir: &Path,
) -> io::Result<Option<ProcessInfo>> {
    let expected_bin = canonicalize_or_abs(binary_path);
    let expected_dir = canonicalize_or_abs(user_data_dir);
    let port_str = debug_port.to_string();

    let processes = list_processes()?;
    let mut fallback_match: Option<ProcessInfo> = None;

    for proc_info in processes {
        if canonicalize_or_abs(&proc_info.exe_path) != expected_bin {
            continue;
        }
        if extract_arg_value(&proc_info.argv, "--remote-debugging-port") != Some(port_str.as_str())
        {
            continue;
        }
        let dir_matches = extract_arg_value(&proc_info.argv, "--user-data-dir")
            .is_some_and(|val| canonicalize_or_abs(Path::new(val)) == expected_dir);
        if !dir_matches {
            continue;
        }

        let is_sub_process = extract_arg_value(&proc_info.argv, "--type").is_some();
        if !is_sub_process {
            return Ok(Some(proc_info));
        }
        if fallback_match.is_none() {
            fallback_match = Some(proc_info);
        }
    }

    Ok(fallback_match)
}

/// Sends `SIGKILL` to `pid`. Callers MUST verify process ownership first via
/// [`verify_launch_owner`] or [`find_profile_dir_holders`].
///
/// Treats `ESRCH` (already exited) as `Ok(())`, and refuses to signal PID 0 or the current process.
#[cfg(unix)]
pub fn send_sigkill(pid: u32) -> io::Result<()> {
    if pid == 0 || pid == std::process::id() || pid > i32::MAX as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to send SIGKILL to unsafe pid {pid}"),
        ));
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(err)
}

#[cfg(not(unix))]
pub fn send_sigkill(_pid: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SIGKILL is only supported on Unix platforms",
    ))
}

/// Extracts the value for a CLI flag in either `--flag=value` or `["--flag", "value"]` form.
pub fn extract_arg_value<'a>(argv: &'a [String], flag: &str) -> Option<&'a str> {
    let prefix = format!("{flag}=");
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        if let Some(val) = arg.strip_prefix(&prefix) {
            return Some(val);
        }
        if arg == flag {
            return iter.next().map(String::as_str);
        }
    }
    None
}

/// Canonicalizes `path` if it exists, or resolves the deepest existing ancestor so macOS
/// symlinks like `/var` -> `/private/var` normalize identically even for non-existent paths.
pub fn canonicalize_or_abs(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };

    if let Ok(canon) = std::fs::canonicalize(&abs) {
        return canon;
    }

    let normalized = lexical_normalize(&abs);
    let mut missing_segments = Vec::new();
    let mut cursor = normalized.as_path();

    while !cursor.exists() {
        if let Some(name) = cursor.file_name() {
            missing_segments.push(name.to_os_string());
        }
        match cursor.parent() {
            Some(parent) => cursor = parent,
            None => break,
        }
    }

    let mut base = if cursor.exists() {
        std::fs::canonicalize(cursor).unwrap_or_else(|_| cursor.to_path_buf())
    } else {
        cursor.to_path_buf()
    };

    for seg in missing_segments.into_iter().rev() {
        base.push(seg);
    }

    base
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Parses a raw macOS `sysctl([CTL_KERN, KERN_PROCARGS2, pid])` buffer:
/// - bytes `0..4`: native-endian `argc: i32`
/// - `exec_path\0`: NUL-terminated executable path
/// - zero or more `\0` alignment padding bytes
/// - strictly `argc` NUL-terminated `argv[0..argc]` strings (stops before `envp`!).
pub fn parse_kern_procargs2(buf: &[u8]) -> Option<(PathBuf, Vec<String>)> {
    if buf.len() < 4 {
        return None;
    }

    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc <= 0 || argc > 100_000 {
        return None;
    }

    let mut pos = 4usize;

    // 1. Read exec_path up to first NUL byte.
    let exec_end = buf[pos..].iter().position(|&b| b == 0)?;
    let exec_str = String::from_utf8_lossy(&buf[pos..pos + exec_end]).into_owned();
    pos += exec_end + 1;

    // 2. Skip alignment NUL bytes between exec_path and argv[0].
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }

    // 3. Read strictly `argc` NUL-terminated arguments; stop immediately before envp.
    let mut argv = Vec::with_capacity(argc as usize);
    for _ in 0..argc {
        if pos >= buf.len() {
            break;
        }
        let rel_end = buf[pos..].iter().position(|&b| b == 0).unwrap_or(buf.len() - pos);
        let arg = String::from_utf8_lossy(&buf[pos..pos + rel_end]).into_owned();
        argv.push(arg);
        pos = (pos + rel_end).saturating_add(1);
    }

    Some((PathBuf::from(exec_str), argv))
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;

    const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;

    extern "C" {
        fn proc_listallpids(buffer: *mut c_void, buffersize: libc::c_int) -> libc::c_int;
        fn proc_pidpath(pid: libc::c_int, buffer: *mut c_void, buffersize: u32) -> libc::c_int;
    }

    pub(super) fn list_all_pids() -> io::Result<Vec<libc::pid_t>> {
        let estimated = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
        if estimated < 0 {
            return Err(io::Error::last_os_error());
        }

        let capacity = ((estimated as usize) + 128).max(512);
        let mut pids = vec![0 as libc::pid_t; capacity];
        let buf_bytes = (pids.len() * size_of::<libc::pid_t>()) as libc::c_int;

        let count = unsafe { proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), buf_bytes) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }

        let actual = (count as usize).min(pids.len());
        pids.truncate(actual);
        Ok(pids)
    }

    pub(super) fn pid_path(pid: libc::c_int) -> Option<PathBuf> {
        let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
        let len = unsafe {
            proc_pidpath(
                pid,
                buf.as_mut_ptr().cast::<c_void>(),
                PROC_PIDPATHINFO_MAXSIZE,
            )
        };
        if len <= 0 {
            return None;
        }
        let len = (len as usize).min(buf.len());
        let path_str = String::from_utf8_lossy(&buf[..len]).into_owned();
        if path_str.is_empty() {
            None
        } else {
            Some(PathBuf::from(path_str))
        }
    }

    pub(super) fn pid_argv(pid: libc::c_int) -> Option<Vec<String>> {
        let mut mib: [libc::c_int; 3] = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut size: libc::size_t = 0;

        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || size == 0 {
            return None;
        }

        // Allocate with small headroom in case arguments grew slightly; retry once on ENOMEM.
        let mut alloc_size = size.saturating_add(1024);
        for _ in 0..2 {
            let mut buf = vec![0u8; alloc_size];
            let mut out_size = buf.len();
            let rc = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    mib.len() as libc::c_uint,
                    buf.as_mut_ptr().cast::<c_void>(),
                    &mut out_size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc == 0 {
                buf.truncate(out_size);
                return parse_kern_procargs2(&buf).map(|(_, argv)| argv);
            }
            if io::Error::last_os_error().raw_os_error() == Some(libc::ENOMEM) {
                alloc_size = alloc_size.saturating_mul(2);
                continue;
            }
            return None;
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_kern_procargs2_handles_spaces_cyrillic_empty_args_and_stops_before_envp() {
        let mut buf = Vec::new();
        let argc: i32 = 4;
        buf.extend_from_slice(&argc.to_ne_bytes());
        buf.extend_from_slice(
            "/Volumes/YurySSD/Мои приложения/Chromium.app/Contents/MacOS/Chromium\0".as_bytes(),
        );
        // Alignment padding bytes
        buf.extend_from_slice(&[0, 0, 0]);
        // argv[0..4]
        buf.extend_from_slice(
            "/Volumes/YurySSD/Мои приложения/Chromium.app/Contents/MacOS/Chromium\0".as_bytes(),
        );
        buf.extend_from_slice(
            "--user-data-dir=/Users/test/Library/Application Support/AntiDebrowser/Мои профили/p_1\0"
                .as_bytes(),
        );
        buf.extend_from_slice(b"\0"); // empty argument
        buf.extend_from_slice(b"--remote-debugging-port=9444\0");
        // envp (must NOT be included in argv!)
        buf.extend_from_slice(b"GOOGLE_API_KEY=no\0SECRET_TOKEN=must_not_leak\0");

        let (exe, argv) = parse_kern_procargs2(&buf).expect("parse KERN_PROCARGS2");
        assert_eq!(
            exe,
            PathBuf::from("/Volumes/YurySSD/Мои приложения/Chromium.app/Contents/MacOS/Chromium")
        );
        assert_eq!(argv.len(), 4);
        assert_eq!(
            argv[1],
            "--user-data-dir=/Users/test/Library/Application Support/AntiDebrowser/Мои профили/p_1"
        );
        assert_eq!(argv[2], "");
        assert_eq!(argv[3], "--remote-debugging-port=9444");
        assert!(
            !argv.iter().any(|a| a.contains("SECRET_TOKEN")),
            "envp must never bleed into argv"
        );
    }

    #[test]
    fn extract_arg_value_supports_equals_and_split_forms() {
        let argv = vec![
            "chromium".to_owned(),
            "--user-data-dir=/tmp/Мои профили/p 1".to_owned(),
            "--remote-debugging-port".to_owned(),
            "9335".to_owned(),
        ];
        assert_eq!(
            extract_arg_value(&argv, "--user-data-dir"),
            Some("/tmp/Мои профили/p 1")
        );
        assert_eq!(
            extract_arg_value(&argv, "--remote-debugging-port"),
            Some("9335")
        );
        assert_eq!(extract_arg_value(&argv, "--missing"), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn inspect_and_list_find_current_test_process_with_real_exe_and_argv() {
        let my_pid = std::process::id();
        let my_exe = std::env::current_exe().expect("current_exe");

        let info = inspect_process(my_pid).expect("inspect current process");
        assert_eq!(info.pid, my_pid);
        assert_eq!(
            canonicalize_or_abs(&info.exe_path),
            canonicalize_or_abs(&my_exe)
        );
        assert!(!info.argv.is_empty(), "current process argv must not be empty");

        let all = list_processes().expect("list_processes");
        assert!(
            all.iter().any(|p| p.pid == my_pid),
            "list_processes must include current process"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn verify_launch_owner_and_find_profile_dir_holders_match_spawned_child_with_spaces_and_cyrillic()
    {
        use std::process::{Command, Stdio};

        let dir = std::env::temp_dir().join(format!(
            "antidebrowser Мои профили {}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let zsh_bin = Path::new("/bin/zsh");
        let mut child = Command::new(zsh_bin)
            .arg("-c")
            .arg("read _")
            .arg("--")
            .arg(format!("--user-data-dir={}", dir.display()))
            .arg("--remote-debugging-port=9876")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn /bin/zsh");

        let pid = child.id();

        // Give the child a moment to complete execve so KERN_PROCARGS2 reflects its argv.
        std::thread::sleep(std::time::Duration::from_millis(80));

        let holders = find_profile_dir_holders(&dir).expect("find holders");
        let owner = verify_launch_owner(zsh_bin, 9876, &dir).expect("verify owner");
        let wrong_port = verify_launch_owner(zsh_bin, 9877, &dir).expect("wrong port");

        // Always clean up child before asserting.
        send_sigkill(pid).expect("sigkill child");
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            holders.iter().any(|p| p.pid == pid),
            "expected spawned child pid {pid} in holders: {holders:?}"
        );
        assert_eq!(owner.as_ref().map(|p| p.pid), Some(pid));
        assert!(wrong_port.is_none());
    }
}
