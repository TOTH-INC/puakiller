//! Built-in Web Companion EXE uninstall policy. A display name, an
//! installer hash in Downloads or a command from a hive is insufficient.
use crate::uninstall::{Product, Scope};
use std::{
    io,
    path::{Path, PathBuf},
};

#[cfg(windows)]
mod installed;
#[cfg(windows)]
pub(crate) use installed::{current, machine, profile};

pub(crate) const ID: &str = "web-companion";
pub(crate) const LABEL: &str = "Web Companion (Lavasoft)";
const INSTALLERS: [&str; 3] = [
    "WebCompanionInstaller.exe",
    "WebCompanion-Installer.exe",
    "WCInstaller.exe",
];
const SIGNERS: [&str; 5] = [
    "LAVASOFT SOFTWARE CANADA (7270356 CANADA INC.)",
    "7270356 Canada Inc.",
    "Lavasoft Software Canada Inc.",
    "Lavasoft Software Canada",
    "Lavasoft Limited",
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Registration {
    name: String,
    publisher: String,
    windows_installer: u32,
    location: String,
    command: String,
    quiet: String,
}

fn clean(s: &str) -> &str {
    s.trim_end_matches('\0').trim_ascii()
}

fn application_identity(product: &str, original: &str) -> bool {
    ["Web Companion", "WebCompanion"]
        .iter()
        .any(|name| name.eq_ignore_ascii_case(clean(product)))
        && clean(original).eq_ignore_ascii_case("WebCompanion.exe")
}

fn installer_identity(product: &str, original: &str) -> bool {
    let product = clean(product);
    let original = clean(original);
    product.eq_ignore_ascii_case("Web Companion Installer")
        && (original.eq_ignore_ascii_case("Installer.exe")
            || INSTALLERS
                .iter()
                .any(|name| name.eq_ignore_ascii_case(original)))
}

fn location_matches(location: &str, app: &Path) -> bool {
    let value = location.trim_ascii();
    if value.is_empty() {
        return true;
    }
    let value = value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(value);
    let path = value.strip_suffix('\\').unwrap_or(value);
    [Some(app), app.parent()]
        .into_iter()
        .flatten()
        .any(|p| p.to_str().is_some_and(|s| s.eq_ignore_ascii_case(path)))
}

// Match the complete known path first, including unquoted spaces. Never
// split it on whitespace, expand environment variables or resolve a short
// name. Even a validated locale is discarded, never passed to the child.
fn command_matches(command: &str, exe: &Path, scope: Scope) -> bool {
    let Some(path) = exe.to_str() else {
        return false;
    };
    if path.contains('"') || command.chars().any(char::is_control) {
        return false;
    }
    let command = command.trim_ascii();
    let (quoted, command) = match command.strip_prefix('"') {
        Some(s) => (true, s),
        None => (false, command),
    };
    let Some((file, tail)) = command.split_at_checked(path.len()) else {
        return false;
    };
    if !file.eq_ignore_ascii_case(path) {
        return false;
    }
    let Some(tail) = (if quoted {
        tail.strip_prefix('"')
    } else {
        Some(tail)
    }) else {
        return false;
    };
    if !tail.starts_with(' ') {
        return false;
    }
    let mut args = tail.split_ascii_whitespace();
    for arg in Product::WebCompanion.args(scope) {
        if !args.next().is_some_and(|s| s.eq_ignore_ascii_case(arg)) {
            return false;
        }
    }
    let Some(extra) = args.next() else {
        return true;
    };
    args.next().is_none()
        && extra
            .strip_prefix("--lang=")
            .and_then(|s| s.split_once('-'))
            .is_some_and(|(lang, country)| {
                (2..=3).contains(&lang.len())
                    && country.len() == 2
                    && lang
                        .bytes()
                        .chain(country.bytes())
                        .all(|b| b.is_ascii_alphabetic())
            })
}

impl Registration {
    fn no_command(&self) -> bool {
        self.command.is_empty() && self.quiet.is_empty()
    }

    fn needs_application(&self) -> bool {
        self.no_command() || self.publisher.is_empty()
    }

    // The returned path is always constructed from a known root and fixed
    // components. A supplied InstallLocation can only narrow the result.
    fn target(&self, roots: &[PathBuf], scope: Scope) -> io::Result<PathBuf> {
        if !["Web Companion", LABEL]
            .iter()
            .any(|v| v.eq_ignore_ascii_case(self.name.trim()))
            || (!self.publisher.is_empty()
                && !["Lavasoft", "Lavasoft Ltd"]
                    .iter()
                    .chain(&SIGNERS)
                    .any(|v| v.eq_ignore_ascii_case(self.publisher.trim())))
        {
            return Err(io::Error::other(
                "unrecognized Web Companion name or publisher",
            ));
        }
        if self.windows_installer != 0 {
            return Err(io::Error::other(
                "MSI registration cannot authorize an EXE uninstall",
            ));
        }
        let mut matched = None;
        for root in roots {
            if !root.is_absolute()
                || root
                    .components()
                    .any(|p| p == std::path::Component::ParentDir)
            {
                continue;
            }
            let app = root
                .join("Lavasoft")
                .join("Web Companion")
                .join("Application");
            if !location_matches(&self.location, &app) {
                continue;
            }
            // A missing value is different from a conflicting command.
            // Discovery is restricted to fixed locations. Both files must
            // still pass the pinned signature and PE checks before launch.
            if self.needs_application()
                && crate::scan::check_path(&app.join("WebCompanion.exe")).is_err()
            {
                continue;
            }
            for name in INSTALLERS {
                let exe = app.join(name);
                if (self.no_command() && crate::scan::check_path(&exe).is_ok())
                    || command_matches(&self.command, &exe, scope)
                    || command_matches(&self.quiet, &exe, scope)
                {
                    if matched.as_ref().is_some_and(|other| other != &exe) {
                        return Err(io::Error::other("conflicting Web Companion uninstallers"));
                    }
                    matched = Some(exe);
                }
            }
        }
        matched.ok_or_else(|| {
            io::Error::other(if self.needs_application() {
                "incomplete registration and no matching Web Companion application/installer pair"
            } else {
                "no matching Lavasoft Application path and uninstall switches"
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{self, Index};

    fn root() -> PathBuf {
        std::env::temp_dir()
            .join("Sample Profile")
            .join("AppData")
            .join("Roaming")
    }

    fn example(name: &str) -> (Registration, PathBuf) {
        let app = root()
            .join("Lavasoft")
            .join("Web Companion")
            .join("Application");
        let exe = app.join(name);
        (
            Registration {
                name: "Web Companion".into(),
                publisher: "Lavasoft".into(),
                command: format!(r#""{}" --uninstall --nonadmin"#, exe.display()),
                ..Default::default()
            },
            exe,
        )
    }

    #[test]
    fn requires_exact_approval_of_the_active_product() {
        let rules = scan::rules();
        let web = rules.iter().find(|r| r.id == ID).unwrap();
        assert!(Index::new(&rules).web_companion_enabled());
        assert!(!Index::build(&rules, vec![]).web_companion_enabled());
        assert!(!Index::build(&[], vec![web.clone()]).web_companion_enabled());
        let mut changed = web.clone();
        changed.names.push("Additional name".into());
        assert!(!Index::build(&[changed], vec![web.clone()]).web_companion_enabled());
        let mut changed = web.clone();
        changed.hashes.clear();
        assert!(!Index::build(&[changed.clone()], vec![changed]).web_companion_enabled());
    }

    #[test]
    fn matches_known_installers_in_both_scopes_with_fixed_switches() {
        for name in INSTALLERS {
            let (mut r, exe) = example(name);
            assert_eq!(r.target(&[root()], Scope::Owner).unwrap(), exe);
            assert!(r.target(&[root()], Scope::Machine).is_err());
            r.name = LABEL.into();
            r.location = format!("{}\\", exe.parent().unwrap().parent().unwrap().display());
            r.quiet = format!("{} --uninstall --lang=en-US", exe.display()).to_ascii_lowercase();
            r.command.clear();
            assert_eq!(r.target(&[root()], Scope::Machine).unwrap(), exe);
            assert!(r.target(&[root()], Scope::Owner).is_err());
            r.command = format!("{} --uninstall --nonadmin", exe.display());
            r.quiet.clear();
            assert_eq!(r.target(&[root()], Scope::Owner).unwrap(), exe);
        }
    }

    #[test]
    fn rejects_other_scopes_redirection_and_extra_switches() {
        let (r, exe) = example(INSTALLERS[0]);
        let path = exe.display();
        for command in [
            format!("cmd.exe /c {path} --uninstall --nonadmin"),
            format!("\"{path}\"--uninstall --nonadmin"),
            format!("{path}.exe --uninstall --nonadmin"),
            format!("{path} --uninstall --nonadmin --lang=en-US /run"),
            format!("{path} --uninstall --nonadmin --lang=en-&a"),
            format!("{path} --uninstall --nonadmin\0"),
            format!("{path} --uninstall --nonadmin\n"),
            format!("{path} --uninstall --nonadmin --install"),
            format!("{path} --uninstall --nonadmin & exit"),
            r.command
                .replace(INSTALLERS[0], r"..\Application\WebCompanionInstaller.exe"),
            r.command.replace(INSTALLERS[0], "WebCompanion.exe"),
            r.command.replace("Lavasoft", "Unknown"),
            String::new(),
        ] {
            let changed = Registration {
                command,
                ..r.clone()
            };
            assert!(changed.target(&[root()], Scope::Owner).is_err());
        }
        assert!(r.target(&[root().join("other")], Scope::Owner).is_err());
        for changed in [
            Registration {
                windows_installer: 1,
                ..r.clone()
            },
            Registration {
                name: "Web Companion Toolkit".into(),
                ..r.clone()
            },
            Registration {
                publisher: "Lavasoft Other".into(),
                ..r.clone()
            },
            Registration {
                location: "Unrelated".into(),
                ..r.clone()
            },
            Registration {
                quiet: example(INSTALLERS[1]).0.command,
                ..r.clone()
            },
        ] {
            assert!(changed.target(&[root()], Scope::Owner).is_err());
        }
    }

    #[test]
    fn incomplete_registration_requires_one_pair_and_cannot_override_a_conflict() {
        let root = std::env::temp_dir().join(format!("wc-pair-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let app = root
            .join("Lavasoft")
            .join("Web Companion")
            .join("Application");
        std::fs::create_dir_all(&app).unwrap();
        let roots = std::slice::from_ref(&root);
        let exe = app.join(INSTALLERS[0]);
        let mut r = Registration {
            name: "Web Companion".into(),
            ..Default::default()
        };
        assert!(r.needs_application());
        assert!(r.target(roots, Scope::Owner).is_err());
        std::fs::write(&exe, b"inert").unwrap();
        assert!(r.target(roots, Scope::Owner).is_err());
        std::fs::write(app.join("WebCompanion.exe"), b"inert").unwrap();
        assert_eq!(r.target(roots, Scope::Owner).unwrap(), exe);
        r.command = "some-other-installer.exe --uninstall".into();
        assert!(r.target(roots, Scope::Owner).is_err());
        r.command.clear();
        r.publisher = "Unrelated".into();
        assert!(r.target(roots, Scope::Owner).is_err());
        r.publisher = "Lavasoft".into();
        assert!(r.needs_application());
        std::fs::write(app.join(INSTALLERS[1]), b"inert").unwrap();
        assert!(r.target(roots, Scope::Owner).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_unrelated_or_renamed_programs_from_the_same_company() {
        assert!(application_identity("WebCompanion", "WebCompanion.exe"));
        assert!(application_identity("Web Companion", "WebCompanion.exe"));
        assert!(!application_identity(
            "Web Companion Installer",
            "WebCompanion.exe"
        ));
        assert!(!application_identity("Web Companion", "Other.exe"));
        assert!(installer_identity(
            "Web Companion Installer",
            "Installer.exe"
        ));
        assert!(installer_identity(
            "Web Companion Installer\0",
            "WCInstaller.exe"
        ));
        assert!(!installer_identity("Web Companion", "WebCompanion.exe"));
        assert!(!installer_identity("Something Else", "Installer.exe"));
        assert!(!installer_identity(
            "Web Companion Installer",
            "Installer.exe\0other"
        ));
    }
}
