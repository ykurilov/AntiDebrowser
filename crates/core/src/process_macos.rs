//! Native process inspection & termination:
//! - macOS: `libSystem` (`proc_listallpids`, `proc_pidpath`, `sysctl(CTL_KERN, KERN_PROCARGS2)`).
//! - Windows: `sysinfo` (`System::refresh_processes_specifics`, `Process::kill`).
//! Safe for spaces and Unicode in paths/args.

use std::io;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub exe_path: PathBuf,
    pub argv: Vec<String>,
}

#[cfg(target_os = "macos")]
pub fn list_processes() -> io::Result<Vec<ProcessInfo>> {
    Ok(macos_impl::list_all_pids()?
        .into_iter()
        .filter(|&pid| pid > 0)
        .filter_map(|pid| inspect_process(pid as u32))
        .collect())
}

#[cfg(target_os = "windows")]
pub fn list_processes() -> io::Result<Vec<ProcessInfo>> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);

    Ok(sys
        .processes()
        .iter()
        .filter_map(|(pid, proc_)| {
            let pid_u32 = pid.as_u32();
            if pid_u32 == 0 {
                return None;
            }
            let exe_path = strip_windows_verbatim_prefix(proc_.exe()?.to_path_buf());
            if exe_path.as_os_str().is_empty() {
                return None;
            }
            let argv = proc_
                .cmd()
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            Some(ProcessInfo {
                pid: pid_u32,
                exe_path,
                argv,
            })
        })
        .collect())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn list_processes() -> io::Result<Vec<ProcessInfo>> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "process listing only supported on macOS and Windows"))
}

#[cfg(target_os = "macos")]
pub fn inspect_process(pid: u32) -> Option<ProcessInfo> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let p = pid as libc::c_int;
    let exe_path = macos_impl::pid_path(p)?;
    let argv = macos_impl::pid_argv(p).unwrap_or_default();
    Some(ProcessInfo { pid, exe_path, argv })
}

#[cfg(target_os = "windows")]
pub fn inspect_process(pid: u32) -> Option<ProcessInfo> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    if pid == 0 {
        return None;
    }
    let spid = Pid::from_u32(pid);
    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[spid]), true, kind);
    let proc_ = sys.process(spid)?;
    let exe_path = strip_windows_verbatim_prefix(proc_.exe()?.to_path_buf());
    if exe_path.as_os_str().is_empty() {
        return None;
    }
    let argv = proc_
        .cmd()
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    Some(ProcessInfo { pid, exe_path, argv })
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn inspect_process(_pid: u32) -> Option<ProcessInfo> {
    None
}

/// Finds all processes whose `argv` contains `--user-data-dir=<abs_path>` (canonically matched).
pub fn find_profile_dir_holders(user_data_dir: &Path) -> io::Result<Vec<ProcessInfo>> {
    let target = canonicalize_or_abs(user_data_dir);
    Ok(list_processes()?
        .into_iter()
        .filter(|p| {
            extract_arg_value(&p.argv, "--user-data-dir")
                .is_some_and(|v| paths_match(&canonicalize_or_abs(Path::new(v)), &target))
        })
        .collect())
}

fn matches_launch_owner(
    p: &ProcessInfo,
    expected_bin: &Path,
    debug_port: u16,
    port_str: &str,
    expected_dir: &Path,
) -> bool {
    let port_matches = if debug_port == 0 {
        extract_arg_value(&p.argv, "--remote-debugging-port").is_none()
    } else {
        extract_arg_value(&p.argv, "--remote-debugging-port") == Some(port_str)
    };
    paths_match(&canonicalize_or_abs(&p.exe_path), expected_bin)
        && port_matches
        && extract_arg_value(&p.argv, "--user-data-dir")
            .is_some_and(|v| paths_match(&canonicalize_or_abs(Path::new(v)), expected_dir))
}

fn is_main_browser_process(p: &ProcessInfo) -> bool {
    extract_arg_value(&p.argv, "--type").is_none()
}

fn select_launch_owner(
    processes: impl IntoIterator<Item = ProcessInfo>,
    expected_bin: &Path,
    debug_port: u16,
    port_str: &str,
    expected_dir: &Path,
) -> Option<ProcessInfo> {
    processes.into_iter().find(|p| {
        matches_launch_owner(p, expected_bin, debug_port, port_str, expected_dir)
            && is_main_browser_process(p)
    })
}

/// Verifies ownership of a Chromium launch by matching `(exe_path, debug_port, user_data_dir)`,
/// preferring `preferred_pid` (when provided and matching as a main process without `--type=`)
/// so a short-lived pre-exec forked child cannot shadow the recorded browser PID.
/// Helper processes carrying `--type=` are never selected as owners.
pub fn verify_launch_owner_preferring_pid(
    binary_path: &Path,
    debug_port: u16,
    user_data_dir: &Path,
    preferred_pid: Option<u32>,
) -> io::Result<Option<ProcessInfo>> {
    let expected_bin = canonicalize_or_abs(binary_path);
    let expected_dir = canonicalize_or_abs(user_data_dir);
    let port_str = debug_port.to_string();
    if let Some(pid) = preferred_pid.filter(|&p| p > 0) {
        if let Some(p) = inspect_process(pid) {
            if matches_launch_owner(&p, &expected_bin, debug_port, &port_str, &expected_dir)
                && is_main_browser_process(&p)
            {
                return Ok(Some(p));
            }
        }
    }
    Ok(select_launch_owner(
        list_processes()?,
        &expected_bin,
        debug_port,
        &port_str,
        &expected_dir,
    ))
}

/// Verifies ownership of a Chromium launch by matching `(exe_path, debug_port, user_data_dir)`,
/// preferring the main browser process (no `--type=` switch).
/// When `debug_port == 0` (CDP disabled for protected profiles), verifies `--remote-debugging-port` is absent.
pub fn verify_launch_owner(binary_path: &Path, debug_port: u16, user_data_dir: &Path) -> io::Result<Option<ProcessInfo>> {
    verify_launch_owner_preferring_pid(binary_path, debug_port, user_data_dir, None)
}

/// Sends `SIGTERM` (Unix) or graceful close request (Windows) to `pid`; refuses PID 0 or current process.
#[cfg(unix)]
pub fn send_sigterm(pid: u32) -> io::Result<()> {
    if pid == 0 || pid == std::process::id() || pid > i32::MAX as u32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("refusing to send SIGTERM to unsafe pid {pid}")));
    }
    if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) { Ok(()) } else { Err(err) }
}

#[cfg(target_os = "windows")]
pub fn send_sigterm(pid: u32) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    if pid == 0 || pid == std::process::id() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to terminate unsafe pid {pid}"),
        ));
    }
    let _ = std::process::Command::new("taskkill")
        .args(["/PID", &pid.to_string()])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    Ok(())
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn send_sigterm(_pid: u32) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "process termination is only supported on Unix and Windows"))
}

/// Sends `SIGKILL` to `pid`; treats `ESRCH` as `Ok(())` and refuses PID 0 or current process.
#[cfg(unix)]
pub fn send_sigkill(pid: u32) -> io::Result<()> {
    if pid == 0 || pid == std::process::id() || pid > i32::MAX as u32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("refusing to send SIGKILL to unsafe pid {pid}")));
    }
    if unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) } == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) { Ok(()) } else { Err(err) }
}

#[cfg(target_os = "windows")]
pub fn send_sigkill(pid: u32) -> io::Result<()> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

    if pid == 0 || pid == std::process::id() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to terminate unsafe pid {pid}"),
        ));
    }
    let spid = Pid::from_u32(pid);
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[spid]), true, ProcessRefreshKind::nothing());
    let Some(proc_) = sys.process(spid) else {
        return Ok(());
    };
    if proc_.kill() {
        return Ok(());
    }
    // Process may have exited concurrently between lookup and kill (equivalent to ESRCH).
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[spid]), true, ProcessRefreshKind::nothing());
    if sys.process(spid).is_none() {
        Ok(())
    } else {
        Err(io::Error::other(format!("failed to terminate pid {pid}")))
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn send_sigkill(_pid: u32) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "process termination is only supported on Unix and Windows"))
}

/// Strips Windows extended-length verbatim path prefixes (`\\?\` and `\\?\UNC\`)
/// so canonicalized paths match standard `C:\...` and `\\server\share\...` CLI flags.
pub fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path
}

/// Compares two paths: case-insensitively with slash normalization on Windows, exact on Unix.
pub fn paths_match(a: &Path, b: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        paths_match_windows(a, b)
    }
    #[cfg(not(target_os = "windows"))]
    {
        a == b
    }
}

#[cfg(any(target_os = "windows", test))]
fn paths_match_windows(a: &Path, b: &Path) -> bool {
    let na = strip_windows_verbatim_prefix(a.to_path_buf())
        .to_string_lossy()
        .replace('/', "\\");
    let nb = strip_windows_verbatim_prefix(b.to_path_buf())
        .to_string_lossy()
        .replace('/', "\\");
    na.trim_end_matches('\\').to_lowercase() == nb.trim_end_matches('\\').to_lowercase()
}

/// Extracts a CLI flag value in either `--flag=value` or `["--flag", "value"]` form.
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

/// Canonicalizes `path` or its deepest existing ancestor so `/var` and `/private/var` normalize identically.
pub fn canonicalize_or_abs(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map(|cwd| cwd.join(path)).unwrap_or_else(|_| path.to_path_buf())
    };
    if let Ok(canon) = std::fs::canonicalize(&abs) {
        return strip_windows_verbatim_prefix(canon);
    }

    let mut normalized = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => { normalized.pop(); }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut missing = Vec::new();
    let mut cursor = normalized.as_path();
    while !cursor.exists() {
        if let Some(name) = cursor.file_name() {
            missing.push(name.to_os_string());
        }
        let Some(parent) = cursor.parent() else { break };
        cursor = parent;
    }
    let mut base = if cursor.exists() {
        std::fs::canonicalize(cursor)
            .map(strip_windows_verbatim_prefix)
            .unwrap_or_else(|_| strip_windows_verbatim_prefix(cursor.to_path_buf()))
    } else {
        strip_windows_verbatim_prefix(cursor.to_path_buf())
    };
    for seg in missing.into_iter().rev() {
        base.push(seg);
    }
    strip_windows_verbatim_prefix(base)
}

/// Parses raw macOS `KERN_PROCARGS2`: `argc: i32`, `exec_path\0`, NUL padding, and strictly `argc` args (no `envp`).
pub fn parse_kern_procargs2(buf: &[u8]) -> Option<(PathBuf, Vec<String>)> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    if !(1..=100_000).contains(&argc) {
        return None;
    }
    let mut pos = 4usize;
    let exec_end = buf[pos..].iter().position(|&b| b == 0)?;
    let exec_path = PathBuf::from(String::from_utf8_lossy(&buf[pos..pos + exec_end]).into_owned());
    pos += exec_end + 1;
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }

    let mut argv = Vec::with_capacity(argc as usize);
    for _ in 0..argc {
        if pos >= buf.len() {
            break;
        }
        let rel_end = buf[pos..].iter().position(|&b| b == 0).unwrap_or(buf.len() - pos);
        argv.push(String::from_utf8_lossy(&buf[pos..pos + rel_end]).into_owned());
        pos = (pos + rel_end).saturating_add(1);
    }
    Some((exec_path, argv))
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::*;
    use std::ffi::c_void;

    const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;

    extern "C" {
        fn proc_listallpids(buffer: *mut c_void, buffersize: libc::c_int) -> libc::c_int;
        fn proc_pidpath(pid: libc::c_int, buffer: *mut c_void, buffersize: u32) -> libc::c_int;
    }

    pub(super) fn list_all_pids() -> io::Result<Vec<libc::pid_t>> {
        let est = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
        if est < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pids = vec![0 as libc::pid_t; ((est as usize) + 128).max(512)];
        let bytes = (pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
        let count = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        pids.truncate((count as usize).min(pids.len()));
        Ok(pids)
    }

    pub(super) fn pid_path(pid: libc::c_int) -> Option<PathBuf> {
        let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
        let len = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), PROC_PIDPATHINFO_MAXSIZE) };
        if len <= 0 {
            return None;
        }
        let s = String::from_utf8_lossy(&buf[..(len as usize).min(buf.len())]).into_owned();
        (!s.is_empty()).then(|| PathBuf::from(s))
    }

    pub(super) fn pid_argv(pid: libc::c_int) -> Option<Vec<String>> {
        let mut mib: [libc::c_int; 3] = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        let mut size: libc::size_t = 0;
        if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, std::ptr::null_mut(), &mut size, std::ptr::null_mut(), 0) } != 0 || size == 0 {
            return None;
        }
        let mut alloc = size.saturating_add(1024);
        for _ in 0..2 {
            let mut buf = vec![0u8; alloc];
            let mut out = buf.len();
            if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut out, std::ptr::null_mut(), 0) } == 0 {
                buf.truncate(out);
                return parse_kern_procargs2(&buf).map(|(_, argv)| argv);
            }
            if io::Error::last_os_error().raw_os_error() == Some(libc::ENOMEM) {
                alloc = alloc.saturating_mul(2);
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
    fn parse_kern_procargs2_and_extract_arg_value() {
        let exec = "/Volumes/Work/Apps/Chromium.app/Contents/MacOS/Chromium";
        let mut buf = 4i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(exec.as_bytes());
        buf.extend_from_slice(&[0, 0, 0, 0]);
        for arg in [
            exec,
            "--user-data-dir=/Users/test/Library/Application Support/AntiDebrowser/Мои профили/p_1",
            "",
            "--remote-debugging-port=9444",
            "GOOGLE_API_KEY=no",
            "SECRET_TOKEN=must_not_leak",
        ] {
            buf.extend_from_slice(arg.as_bytes());
            buf.push(0);
        }
        let (exe, argv) = parse_kern_procargs2(&buf).unwrap();
        assert_eq!(exe, PathBuf::from(exec));
        assert_eq!(argv.len(), 4);
        assert_eq!(argv[1], "--user-data-dir=/Users/test/Library/Application Support/AntiDebrowser/Мои профили/p_1");
        assert_eq!((argv[2].as_str(), argv[3].as_str()), ("", "--remote-debugging-port=9444"));
        assert!(!argv.iter().any(|a| a.contains("SECRET_TOKEN")));

        let split = vec!["chromium".into(), "--user-data-dir=/tmp/Мои профили/p 1".into(), "--remote-debugging-port".into(), "9335".into()];
        assert_eq!(extract_arg_value(&split, "--user-data-dir"), Some("/tmp/Мои профили/p 1"));
        assert_eq!(extract_arg_value(&split, "--remote-debugging-port"), Some("9335"));
        assert_eq!(extract_arg_value(&split, "--missing"), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_macos_inspect_list_and_verify_owner_with_unicode() {
        use std::process::{Command, Stdio};

        let my_pid = std::process::id();
        let info = inspect_process(my_pid).unwrap();
        assert_eq!(canonicalize_or_abs(&info.exe_path), canonicalize_or_abs(&std::env::current_exe().unwrap()));
        assert!(!info.argv.is_empty() && list_processes().unwrap().iter().any(|p| p.pid == my_pid));

        let dir = std::env::temp_dir().join(format!("antidebrowser Мои профили {}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let zsh = Path::new("/bin/zsh");
        let mut child = Command::new(zsh)
            .args(["-c", "read _", "--", &format!("--user-data-dir={}", dir.display()), "--remote-debugging-port=9876"])
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().unwrap();
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(80));

        let holders = find_profile_dir_holders(&dir).unwrap();
        let owner = verify_launch_owner(zsh, 9876, &dir).unwrap();
        let wrong_port = verify_launch_owner(zsh, 9877, &dir).unwrap();

        send_sigkill(pid).unwrap();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(holders.iter().any(|p| p.pid == pid));
        assert_eq!(owner.as_ref().map(|p| p.pid), Some(pid));
        assert!(wrong_port.is_none());
    }

    #[test]
    fn windows_verbatim_prefix_strip_and_case_insensitive_path_matching() {
        assert_eq!(
            strip_windows_verbatim_prefix(PathBuf::from(r"\\?\C:\Users\Alice\AppData\Local")),
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\profiles\p_1")),
            PathBuf::from(r"\\server\share\profiles\p_1")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(PathBuf::from("/Users/alice/profiles/p_1")),
            PathBuf::from("/Users/alice/profiles/p_1")
        );

        assert!(paths_match_windows(
            Path::new(r"\\?\C:\Users\Alice\Profiles\p_1"),
            Path::new(r"c:/users/alice/profiles/p_1/")
        ));
        assert!(paths_match_windows(
            Path::new(r"\\?\UNC\files\share\p_1"),
            Path::new(r"\\FILES\share\p_1")
        ));
        assert!(!paths_match_windows(
            Path::new(r"C:\Users\Alice\Profiles\p_1"),
            Path::new(r"C:\Users\Alice\Profiles\p_2")
        ));
        assert!(
            paths_match_windows(
                Path::new(r"\\?\C:\Users\Юрий\Профили\p_1"),
                Path::new(r"c:/users/юрий/профили/p_1/")
            ),
            "Unicode Cyrillic paths in different cases must match on Windows"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn native_windows_inspect_list_and_kill_with_unicode() {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};

        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let my_pid = std::process::id();
        let info = inspect_process(my_pid).unwrap();
        assert!(paths_match(&canonicalize_or_abs(&info.exe_path), &canonicalize_or_abs(&std::env::current_exe().unwrap())));
        assert!(!info.argv.is_empty() && list_processes().unwrap().iter().any(|p| p.pid == my_pid));
        assert!(send_sigkill(0).is_err() && send_sigkill(my_pid).is_err());

        let dir = std::env::temp_dir().join(format!("antidebrowser Мои профили {}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let cmd_exe = PathBuf::from(std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into()));
        let mut child = Command::new(&cmd_exe)
            .args([
                "/Q",
                "/D",
                "/K",
                "rem",
                &format!("--user-data-dir={}", dir.display()),
                "--remote-debugging-port=9876",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().unwrap();
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(120));
        assert!(child.try_wait().unwrap().is_none(), "test cmd.exe process exited prematurely");

        let holders = find_profile_dir_holders(&dir).unwrap();
        let owner = verify_launch_owner(&cmd_exe, 9876, &dir).unwrap();
        let wrong_port = verify_launch_owner(&cmd_exe, 9877, &dir).unwrap();

        send_sigkill(pid).unwrap();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(holders.iter().any(|p| p.pid == pid));
        assert_eq!(owner.as_ref().map(|p| p.pid), Some(pid));
        assert!(wrong_port.is_none());
    }

    #[test]
    fn select_launch_owner_never_picks_helper_process_with_type_flag() {
        let bin = PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium");
        let dir = PathBuf::from("/tmp/profile-a");
        let helper_renderer = ProcessInfo {
            pid: 1001,
            exe_path: bin.clone(),
            argv: vec![
                bin.to_string_lossy().into_owned(),
                "--type=renderer".into(),
                "--remote-debugging-port=9222".into(),
                format!("--user-data-dir={}", dir.display()),
            ],
        };
        let helper_gpu = ProcessInfo {
            pid: 1002,
            exe_path: bin.clone(),
            argv: vec![
                bin.to_string_lossy().into_owned(),
                "--type".into(),
                "gpu-process".into(),
                "--remote-debugging-port=9222".into(),
                format!("--user-data-dir={}", dir.display()),
            ],
        };
        let main_browser = ProcessInfo {
            pid: 1000,
            exe_path: bin.clone(),
            argv: vec![
                bin.to_string_lossy().into_owned(),
                "--remote-debugging-port=9222".into(),
                format!("--user-data-dir={}", dir.display()),
            ],
        };

        let expected_bin = canonicalize_or_abs(&bin);
        let expected_dir = canonicalize_or_abs(&dir);

        // Only helper processes present -> MUST return None (never treat helper as owner).
        let only_helpers = select_launch_owner(
            vec![helper_renderer.clone(), helper_gpu.clone()],
            &expected_bin,
            9222,
            "9222",
            &expected_dir,
        );
        assert!(only_helpers.is_none(), "helper processes must never be selected as launch owner");

        // Main process present alongside helpers -> selects main process.
        let with_main = select_launch_owner(
            vec![helper_renderer, helper_gpu, main_browser],
            &expected_bin,
            9222,
            "9222",
            &expected_dir,
        );
        assert_eq!(with_main.as_ref().map(|p| p.pid), Some(1000));
    }
}
