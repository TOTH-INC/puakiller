//! Stop only verified WPS editors from the installation being removed.
//! The snapshot is discovery only. One process handle identifies the image,
//! receives the termination request and confirms exit, even if a PID is reused.
use crate::{cleanup::Run, scan, session, wps, wps_profile};
use std::{
    io,
    path::{Path, PathBuf},
    time::Instant,
};
use windows::{
    Win32::{
        Foundation::{
            CloseHandle, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, HANDLE, WAIT_OBJECT_0,
            WAIT_TIMEOUT,
        },
        System::{Diagnostics::ToolHelp::*, Threading::*},
    },
    core::PWSTR,
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub(crate) fn suite(path: &Path) -> Option<&Path> {
    let name = path.file_name()?;
    let bin = path.parent()?;
    let release = bin.parent()?;
    let root = release.parent()?;
    (path.is_absolute()
        && wps::EDITORS.iter().any(|e| name.eq_ignore_ascii_case(e))
        && bin.file_name()?.eq_ignore_ascii_case("office6")
        && wps::version(release.file_name()?.to_str()?)
        && root.file_name()?.eq_ignore_ascii_case("WPS Office"))
    .then_some(root)
}

fn candidates() -> io::Result<Vec<(u32, &'static str)>> {
    let snapshot = Handle(
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(io::Error::other)?,
    );
    let mut item = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut result = Vec::new();
    let mut next = unsafe { Process32FirstW(snapshot.0, &mut item) };
    loop {
        if let Err(e) = next {
            return if e.code() == ERROR_NO_MORE_FILES.to_hresult() {
                Ok(result)
            } else {
                Err(io::Error::other(e))
            };
        }
        let name = item.szExeFile.split(|&v| v == 0).next().unwrap_or_default();
        if item.th32ProcessID != std::process::id()
            && let Ok(name) = String::from_utf16(name)
            && let Some(editor) = wps::EDITORS
                .into_iter()
                .find(|e| name.eq_ignore_ascii_case(e))
        {
            result.push((item.th32ProcessID, editor));
        }
        next = unsafe { Process32NextW(snapshot.0, &mut item) };
    }
}

struct Editor {
    process: Handle,
    pid: u32,
    path: PathBuf,
    name: &'static str,
}

impl Editor {
    fn open(pid: u32, name: &'static str, root: &Path, stop: bool) -> io::Result<Option<Self>> {
        let mut rights = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        if stop {
            rights |= PROCESS_TERMINATE;
        }
        let process = match unsafe { OpenProcess(rights, false, pid) } {
            Ok(h) => Handle(h),
            Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Ok(None),
            Err(e) => return Err(io::Error::other(e)),
        };
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        unsafe {
            QueryFullProcessImageNameW(
                process.0,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        }
        .map_err(io::Error::other)?;
        let path =
            PathBuf::from(String::from_utf16(&buf[..len as usize]).map_err(io::Error::other)?);
        if !path
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
            || !suite(&path).is_some_and(|s| s.as_os_str().eq_ignore_ascii_case(root.as_os_str()))
        {
            return Ok(None);
        }
        let editor = Self {
            process,
            pid,
            path,
            name,
        };
        Ok((!editor.exited(0)?).then_some(editor))
    }

    fn exited(&self, ms: u32) -> io::Result<bool> {
        match unsafe { WaitForSingleObject(self.process.0, ms) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn terminate(&self) -> io::Result<()> {
        if let Err(e) = unsafe { TerminateProcess(self.process.0, 1) }
            && !self.exited(0)?
        {
            return Err(io::Error::other(e));
        }
        // No grace period. Windows completes process termination asynchronously.
        if !self.exited(5000)? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "WPS exit unconfirmed after 5s",
            ));
        }
        Ok(())
    }

    fn stop_verified(&self, log: &mut Run) -> io::Result<()> {
        let started = Instant::now();
        let _pins = wps_profile::pin_ancestors(&self.path)?;
        let (file, bytes) = scan::open_binary(&self.path, true)?;
        if !(68..=wps_profile::MAX_EDITOR).contains(&bytes) {
            return Err(io::Error::other(format!(
                "Unexpected WPS editor size | bytes={bytes}"
            )));
        }
        let identity = wps_profile::verify(&file, &self.path, self.name)?;
        if self.exited(0)? {
            return Ok(());
        }
        log.pending(&format!(
            "WPS FORCE CLOSE | pid={} | path={} | {identity} | unsaved edits may be lost",
            self.pid,
            self.path.display()
        ))?;
        self.terminate()?;
        log.note(&format!(
            "WPS EXIT CONFIRMED | pid={} | process={} | elapsed_ms={}",
            self.pid,
            self.name,
            started.elapsed().as_millis()
        ))
    }
}

// A read-only check immediately before deletion also catches a late restart.
pub(crate) fn ensure_closed(root: &Path) -> io::Result<()> {
    for (pid, name) in candidates()? {
        if let Some(editor) = Editor::open(pid, name, root, false)? {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "WPS still running | pid={pid} | path={}",
                    editor.path.display()
                ),
            ));
        }
    }
    Ok(())
}

pub(crate) fn close(log: &mut Run, root: &Path) -> io::Result<()> {
    if !session::fixed_disk(root) {
        return Err(io::Error::other("WPS installation must be on a local disk"));
    }
    // Retry once for a newly spawned editor. A failure on one PID must not
    // prevent the remaining verified editors from being closed.
    let mut attempted = std::collections::HashSet::new();
    for _ in 0..2 {
        for (pid, name) in candidates()? {
            if !attempted.insert(pid) {
                continue;
            }
            let result = match Editor::open(pid, name, root, true) {
                Ok(Some(editor)) => editor.stop_verified(log),
                Ok(None) => continue,
                Err(e) => Err(e),
            };
            if let Err(error) = result {
                log.note(&format!(
                    "WPS CLOSE FAILED | pid={pid} | process={name} | suite={} | {error}",
                    root.display()
                ))?;
            }
        }
        match ensure_closed(root) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
    ensure_closed(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::windows::process::CommandExt,
        process::{Command, Stdio},
    };

    #[test]
    fn only_classic_versioned_editor_paths_match() {
        let root = Path::new(r"C:\Users\Owner\AppData\Local\Kingsoft\WPS Office");
        for name in wps::EDITORS {
            assert_eq!(
                suite(&root.join(r"12.1.0.30319\Office6").join(name)),
                Some(root)
            );
        }
        for other in [
            r"12.1.0.30319\utility\wps.exe",
            r"12.1.0.30319\office6\wps_host_xa.exe",
            r"12.1.0.30319\office6\wps.exe.bak",
            r"12.1.0.30319\office6\uninst.exe",
            r"12.1\office6\wps.exe",
            r"12.1.0.30319\office6\other\et.exe",
        ] {
            assert!(suite(&root.join(other)).is_none());
        }
        assert!(suite(Path::new(r"C:\Other\12.1.0.30319\office6\wps.exe")).is_none());
    }

    // The test runner copy waits only when explicitly selected as a fixture.
    // Closing the parent pipe also releases it on test failure.
    #[test]
    fn child_waits_on_pipe() {
        if std::env::var_os("PUA_TEST_EDITOR_CHILD").is_some() {
            let _ = io::stdin().read_line(&mut String::new());
        }
    }

    #[test]
    fn unverified_namesake_is_preserved_and_handle_exit_is_confirmed() {
        let home = std::env::temp_dir().join(format!("wps-process-test-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let root = home.join("WPS Office");
        let path = root.join(r"12.1.0.30319\office6\wps.exe");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
        let mut child = Command::new(&path)
            .args(["--exact", "wps_process::tests::child_waits_on_pipe"])
            .env("PUA_TEST_EDITOR_CHILD", "1")
            .creation_flags(CREATE_NO_WINDOW.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(candidates().unwrap().contains(&(pid, "wps.exe")));
        assert!(
            Editor::open(pid, "wps.exe", &home.join(r"other\WPS Office"), true)
                .unwrap()
                .is_none()
        );
        assert!(Editor::open(pid, "et.exe", &root, true).unwrap().is_none());
        let mut log = Run::start(&home).unwrap();
        let blocked = close(&mut log, &root).unwrap_err();
        assert_eq!(blocked.kind(), io::ErrorKind::WouldBlock);
        assert!(child.try_wait().unwrap().is_none());
        drop(log);
        let journal = fs::read_dir(home.join("PUA-Killer/Logs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let notes = fs::read_to_string(journal).unwrap();
        assert!(
            notes.contains(&format!("WPS CLOSE FAILED | pid={pid}")),
            "{notes}"
        );
        assert!(notes.contains("stage=signer"), "{notes}");
        assert!(!notes.contains("WPS FORCE CLOSE"));
        // Exercise the underlying Windows primitive exclusively on this
        // disposable child, independently of the production identity gate.
        let editor = Editor::open(pid, "wps.exe", &root, true).unwrap().unwrap();
        editor.terminate().unwrap();
        assert!(editor.exited(0).unwrap());
        assert_eq!(child.wait().unwrap().code(), Some(1));
        drop(editor);
        drop(child);
        ensure_closed(&root).unwrap();
        fs::remove_dir_all(home).unwrap();
    }
}
