use super::{
    ID, INSTALLERS, LABEL, Registration, SIGNERS, application_identity, installer_identity,
};
use crate::{
    authenticode,
    cleanup::Run,
    scan::{self, Index},
    session,
    uninstall::{Context, Product, Scope},
    wps_access, wps_owner, wps_profile, wps_version,
};
use std::{
    fs::File,
    io::{self, Seek},
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle},
};
use winreg::{RegKey, enums::*};

const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const POLL: Duration = Duration::from_millis(250);
const MAX_WAIT: Duration = Duration::from_secs(180);
const CLEANUP_WAIT: Duration = Duration::from_secs(15);

fn optional<T: Default>(value: io::Result<T>) -> io::Result<T> {
    match value {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        other => other,
    }
}

impl Registration {
    fn read(key: &RegKey) -> io::Result<Self> {
        Ok(Self {
            name: key.get_value("DisplayName")?,
            publisher: optional(key.get_value("Publisher"))?,
            windows_installer: optional(key.get_value("WindowsInstaller"))?,
            location: optional(key.get_value("InstallLocation"))?,
            command: optional(key.get_value("UninstallString"))?,
            quiet: optional(key.get_value("QuietUninstallString"))?,
        })
    }
}

struct Entry {
    path: String,
    view: u32,
    registration: Registration,
}

struct Plan {
    exe: PathBuf,
    entries: Vec<Entry>,
}

impl Plan {
    fn recheck(&self, parent: &RegKey) -> io::Result<()> {
        for entry in &self.entries {
            let key = parent.open_subkey_with_flags(&entry.path, KEY_READ | entry.view)?;
            if Registration::read(&key)? != entry.registration {
                return Err(io::Error::other(
                    "Web Companion registration changed before launch",
                ));
            }
        }
        Ok(())
    }

    fn remaining(&self, parent: &RegKey) -> io::Result<Option<String>> {
        for entry in &self.entries {
            match parent.open_subkey_with_flags(&entry.path, KEY_READ | entry.view) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
                Ok(_) => return Ok(Some("Installed apps registration remains".into())),
            }
        }
        let app = self.exe.parent().unwrap();
        let suite = app.parent().unwrap();
        let binaries = [
            "WebCompanion.exe",
            "CompanionService.WinService.exe",
            "Lavasoft.WCAssistant.WinService.exe",
            "DCIService.exe",
            "mitm_install_tool_dci.exe",
        ]
        .into_iter()
        .chain(INSTALLERS)
        .map(|file| app.join(file))
        .chain([
            suite.join(r"Service\x64\DCIService.exe"),
            suite.join(r"Service\win32\DCIService.exe"),
        ]);
        for path in binaries {
            match scan::check_path(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
                Ok(()) => return Ok(Some(format!("{} remains", path.display()))),
            }
        }
        Ok(None)
    }

    fn confirm(&self, parent: &RegKey, exit: u32, grace: Duration) -> io::Result<String> {
        if exit != 0 {
            return Err(io::Error::other(format!("vendor exit_code={exit}")));
        }
        let started = Instant::now();
        // Some installers leave a helper to remove the original image.
        while let Some(reason) = self.remaining(parent)? {
            if started.elapsed() >= grace {
                return Err(io::Error::other(format!("vendor exit_code=0 | {reason}")));
            }
            std::thread::sleep(POLL);
        }
        Ok(format!(
            "registration and application binaries absent | {}",
            self.exe.display()
        ))
    }
}

fn single_link(file: &File) -> io::Result<()> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
        .map_err(io::Error::other)?;
    if info.nNumberOfLinks != 1 {
        return Err(io::Error::other(
            "expected exactly one link to the vendor binary",
        ));
    }
    Ok(())
}

fn verify_installer(mut file: &File, path: &Path) -> io::Result<&'static str> {
    single_link(file)?;
    let (product, original) = wps_version::file_identity(file)?;
    if !installer_identity(&product, &original) {
        return Err(io::Error::other(
            "unexpected Web Companion installer identity",
        ));
    }
    for signer in SIGNERS {
        file.rewind()?;
        if authenticode::matches_publisher(file, path, signer)? {
            return Ok(signer);
        }
    }
    Err(io::Error::other(
        "unexpected Web Companion installer signer",
    ))
}

// Missing publisher or uninstall command requires independent evidence from
// the installed program in the same pinned directory, signed by the same CN.
fn verified_application(exe: &Path, scope: Scope, signer: &str) -> io::Result<File> {
    let path = exe.with_file_name("WebCompanion.exe");
    let (mut file, _) = scan::open_binary(&path, true)?;
    single_link(&file)?;
    if scope == Scope::Machine {
        wps_access::require_admin_control(&file)?;
    }
    let (product, original) = wps_version::file_identity(&file)?;
    file.rewind()?;
    if !application_identity(&product, &original)
        || !authenticode::matches_publisher(&file, &path, signer)?
    {
        return Err(io::Error::other(
            "installed Web Companion identity or signer mismatch",
        ));
    }
    Ok(file)
}

#[derive(Clone, Copy)]
enum Account<'a> {
    Machine,
    Current,
    Profile(&'a str),
}

impl Account<'_> {
    fn scope(self) -> Scope {
        match self {
            Self::Machine => Scope::Machine,
            Self::Current | Self::Profile(_) => Scope::Owner,
        }
    }

    fn launch(self, log: &mut Run, parent: &RegKey, plan: &Plan) -> io::Result<u32> {
        let scope = self.scope();
        let owner = match self {
            Self::Profile(sid) => Some(
                wps_owner::Owner::find(sid, |_| Ok(()))?
                    .ok_or_else(|| io::Error::other("no matching non-elevated signed-in owner"))?,
            ),
            _ => None,
        };
        let context = Context::new(scope, owner.as_ref())?;
        let exe = &plan.exe;
        if !session::fixed_disk(exe) {
            return Err(io::Error::other(
                "vendor installer must be on a fixed local drive",
            ));
        }
        let pins = wps_profile::pin_ancestors(exe)?;
        let (file, _) = scan::open_binary(exe, true)?;
        if scope == Scope::Machine {
            // Application, Web Companion, Lavasoft, then the image itself.
            for f in pins.iter().rev().take(3).chain([&file]) {
                wps_access::require_admin_control(f)?;
            }
        }
        let signer = verify_installer(&file, exe)?;
        let application = plan
            .entries
            .iter()
            .any(|e| e.registration.needs_application())
            .then(|| verified_application(exe, scope, signer))
            .transpose()?;
        plan.recheck(parent)?;
        let evidence = if application.is_some() {
            "signed pair"
        } else {
            "registered installer"
        };
        log.pending(&format!(
            "UNINSTALL START | {LABEL} | scope={scope:?} | evidence={evidence} | signer={signer} | {}",
            exe.display()
        ))?;
        let mut child = context.spawn(Product::WebCompanion, exe)?;
        // Windows has opened the image. Let the vendor remove its files.
        drop(file);
        drop(application);
        drop(pins);
        let started = Instant::now();
        loop {
            if let Some(exit) = child.try_wait()? {
                return Ok(exit);
            }
            if started.elapsed() >= MAX_WAIT {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "vendor still running after 180s, uninstall unconfirmed",
                ));
            }
            std::thread::sleep(POLL);
        }
    }
}

// Take the snapshot before launching. The vendor can delete its own
// registration during uninstall and HKCU views may share the same key.
fn registered(
    log: &mut Run,
    parent: &RegKey,
    roots: &[PathBuf],
    index: &Index<'_>,
    scope: Scope,
    mut launch: impl FnMut(&mut Run, &Plan) -> io::Result<u32>,
) -> io::Result<()> {
    if !index.web_companion_enabled() {
        return Ok(());
    }
    let mut plans: Vec<Plan> = Vec::new();
    let mut blocked = None;
    for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
        // The normal registration inventory separately records enumeration
        // and access errors. Never treat those errors as proof of removal.
        let Ok(branch) = parent.open_subkey_with_flags(KEY, KEY_READ | view) else {
            continue;
        };
        for sub in branch.enum_keys().flatten() {
            let Ok(key) = branch.open_subkey_with_flags(&sub, KEY_READ | view) else {
                continue;
            };
            let Ok(name) = key.get_value::<String, _>("DisplayName") else {
                continue;
            };
            let publisher = key.get_value::<String, _>("Publisher").unwrap_or_default();
            if !index
                .installed(&name, &publisher, scope == Scope::Machine)
                .is_some_and(|hit| hit.product_id == ID)
            {
                continue;
            }
            let resolved = Registration::read(&key).and_then(|registration| {
                let exe = registration.target(roots, scope)?;
                Ok((exe, registration))
            });
            let (exe, registration) = match resolved {
                Ok(v) => v,
                Err(e) => {
                    blocked = Some(e);
                    continue;
                }
            };
            let entry = Entry {
                path: format!(r"{KEY}\{sub}"),
                view,
                registration,
            };
            if let Some(plan) = plans.iter_mut().find(|p| p.exe == exe) {
                plan.entries.push(entry);
            } else {
                plans.push(Plan {
                    exe,
                    entries: vec![entry],
                });
            }
        }
    }
    if let Some(e) = blocked {
        log.note(&format!(
            "UNINSTALL BLOCKED | {LABEL} | scope={scope:?} | {e}"
        ))?;
    }
    for plan in plans {
        let result = launch(log, &plan)
            .and_then(|exit| plan.confirm(parent, exit, CLEANUP_WAIT))
            .map_err(|e| io::Error::new(e.kind(), format!("{} | {e}", plan.exe.display())));
        log.product_uninstall(ID, LABEL, result)?;
    }
    Ok(())
}

fn run(
    log: &mut Run,
    index: &Index<'_>,
    parent: RegKey,
    roots: &[PathBuf],
    account: Account<'_>,
) -> io::Result<()> {
    registered(log, &parent, roots, index, account.scope(), |log, plan| {
        account.launch(log, &parent, plan)
    })
}

pub(crate) fn machine(log: &mut Run, index: &Index<'_>, roots: &[PathBuf]) -> io::Result<()> {
    run(
        log,
        index,
        RegKey::predef(HKEY_LOCAL_MACHINE),
        roots,
        Account::Machine,
    )
}

pub(crate) fn current(log: &mut Run, index: &Index<'_>, roots: &[PathBuf]) -> io::Result<()> {
    run(
        log,
        index,
        RegKey::predef(HKEY_CURRENT_USER),
        roots,
        Account::Current,
    )
}

pub(crate) fn profile(log: &mut Run, index: &Index<'_>, sid: &str, home: &Path) -> io::Result<()> {
    if !index.web_companion_enabled() {
        return Ok(());
    }
    let parent = match RegKey::predef(HKEY_USERS).open_subkey_with_flags(sid, KEY_READ) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return log.note(&format!(
                "UNINSTALL BLOCKED | {LABEL} | {} | {e}",
                home.display()
            ));
        }
    };
    let roots = [home.join(r"AppData\Roaming"), home.join(r"AppData\Local")];
    run(log, index, parent, &roots, Account::Profile(sid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    // Both views are under our own temporary HKCU branch. No real Uninstall
    // key or vendor program is used. Only the vendor action is simulated.
    fn fixture(name: &str, check: impl FnOnce(&RegKey, &Path, &Path, Run)) {
        let tag = format!("PUAKillerTest-{}-{name}", std::process::id());
        let path = format!(r"Software\{tag}");
        let root = std::env::temp_dir().join(tag);
        fs::create_dir(&root).unwrap();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (parent, disposition) = hkcu.create_subkey(&path).unwrap();
        assert_eq!(disposition, REG_CREATED_NEW_KEY);
        let app = root.join(r"Lavasoft\Web Companion\Application");
        fs::create_dir_all(&app).unwrap();
        let exe = app.join("WCInstaller.exe");
        fs::write(&exe, b"inert installer").unwrap();
        fs::write(app.join("WebCompanion.exe"), b"inert companion").unwrap();
        fs::write(app.join("keep.txt"), b"user data").unwrap();
        let (k, _) = parent.create_subkey(format!(r"{KEY}\Example")).unwrap();
        k.set_value("DisplayName", &"Web Companion").unwrap();
        k.set_value("Publisher", &"Lavasoft").unwrap();
        k.set_value(
            "UninstallString",
            &format!(r#""{}" --uninstall --nonadmin"#, exe.display()),
        )
        .unwrap();
        drop(k);
        check(&parent, &root, &exe, Run::start(&root).unwrap());
        assert_eq!(fs::read(app.join("keep.txt")).unwrap(), b"user data");
        drop(parent);
        hkcu.delete_subkey_all(&path).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    fn read_log(root: &Path) -> String {
        let file = fs::read_dir(root.join(r"PUA-Killer\Logs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        fs::read_to_string(file.path()).unwrap()
    }

    #[test]
    fn registered_install_runs_once_and_requires_registration_and_files_to_disappear() {
        fixture("removed", |parent, root, exe, mut log| {
            let rules = scan::rules();
            let index = Index::new(&rules);
            let mut launches = 0;
            let roots = [root.to_owned()];
            registered(&mut log, parent, &roots, &index, Scope::Owner, |_, plan| {
                launches += 1;
                assert_eq!(plan.exe, exe);
                plan.recheck(parent)?;
                assert!(plan.confirm(parent, 0, Duration::ZERO).is_err());
                parent.delete_subkey(format!(r"{KEY}\Example"))?;
                assert!(plan.confirm(parent, 0, Duration::ZERO).is_err());
                fs::remove_file(exe)?;
                assert!(plan.confirm(parent, 0, Duration::ZERO).is_err());
                fs::remove_file(exe.with_file_name("WebCompanion.exe"))?;
                let service = root.join(r"Lavasoft\Web Companion\Service\x64\DCIService.exe");
                fs::create_dir_all(service.parent().unwrap())?;
                fs::write(&service, b"inert service")?;
                assert!(plan.confirm(parent, 0, Duration::ZERO).is_err());
                fs::remove_file(service)?;
                assert!(plan.confirm(parent, 3010, Duration::ZERO).is_err());
                Ok(0)
            })
            .unwrap();
            assert_eq!(launches, 1);
            registered(&mut log, parent, &roots, &index, Scope::Owner, |_, _| {
                panic!("relaunched after removal")
            })
            .unwrap();
            assert_eq!(log.finish(rules.len(), 1, 0).unwrap(), 0);
            let text = read_log(root);
            assert_eq!(
                text.matches("UNINSTALLED | Web Companion (Lavasoft)")
                    .count(),
                1
            );
            assert!(text.contains("DONE | removed=1 | review=0 | skipped=0 | failed=0"));
        });
    }

    #[test]
    fn fallback_mismatched_scope_and_swapped_registrations_do_not_launch() {
        fixture("blocked", |parent, root, exe, mut log| {
            let rules = scan::rules();
            let index = Index::new(&rules);
            let fallback = Index::build(&rules, vec![]);
            let roots = [root.to_owned()];
            for (idx, scope) in [(&fallback, Scope::Owner), (&index, Scope::Machine)] {
                registered(&mut log, parent, &roots, idx, scope, |_, _| {
                    panic!("unexpected launch")
                })
                .unwrap();
            }
            let (f, _) = scan::open_binary(exe, true).unwrap();
            assert!(verify_installer(&f, exe).is_err());
            drop(f);
            registered(&mut log, parent, &roots, &index, Scope::Owner, |_, plan| {
                let (k, _) = parent.create_subkey(format!(r"{KEY}\Example"))?;
                k.set_value("UninstallString", &"unrelated.exe")?;
                plan.recheck(parent)?;
                panic!("registry change was missed");
            })
            .unwrap();
            assert_eq!(log.finish(rules.len(), 1, 0).unwrap(), 1);
            let text = read_log(root);
            assert!(text.contains("UNINSTALL FAILED | Web Companion (Lavasoft)"));
            assert!(!text.contains("UNINSTALLED |"));
            assert!(text.contains("DONE | removed=0 | review=0 | skipped=0 | failed=1"));
            assert!(exe.exists());
        });
    }
}
