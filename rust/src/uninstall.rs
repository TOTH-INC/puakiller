//! Fixed vendor operations. A registration can match an operation but
//! cannot supply a command line, an environment or a working directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    Machine,
    Owner,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Product {
    Wps,
    WebCompanion,
}

impl Product {
    pub(crate) fn args(self, scope: Scope) -> &'static [&'static str] {
        match (self, scope) {
            (Self::Wps, _) => &["/S"],
            (Self::WebCompanion, Scope::Owner) => &["--uninstall", "--nonadmin"],
            (Self::WebCompanion, Scope::Machine) => &["--uninstall"],
        }
    }
}

#[cfg(windows)]
pub(crate) use process::*;

#[cfg(windows)]
mod process {
    use super::{Product, Scope};
    use crate::{session, wps_owner};
    use std::{
        io,
        os::windows::process::CommandExt,
        path::Path,
        process::{Command, Stdio},
    };
    use windows::Win32::System::{
        RemoteDesktop::ProcessIdToSessionId, Threading::CREATE_NO_WINDOW,
    };

    pub(crate) enum Process {
        Current(std::process::Child),
        Owner(wps_owner::Process),
    }
    impl Process {
        pub(crate) fn try_wait(&mut self) -> io::Result<Option<u32>> {
            match self {
                Self::Current(child) => child
                    .try_wait()
                    .map(|s| s.map(|s| s.code().unwrap_or(-1) as u32)),
                Self::Owner(child) => child.try_wait(),
            }
        }
    }

    // Validate the execution identity before any preparatory actions.
    pub(crate) struct Context<'a> {
        scope: Scope,
        owner: Option<&'a wps_owner::Owner>,
    }

    impl<'a> Context<'a> {
        pub(crate) fn new(scope: Scope, owner: Option<&'a wps_owner::Owner>) -> io::Result<Self> {
            match (scope, owner) {
                (Scope::Owner, None) => session::require_standard_user()?,
                (Scope::Owner, Some(_)) => {} // Owner::find verified SID, session and elevation.
                (Scope::Machine, _) => {
                    let mut id = u32::MAX;
                    unsafe { ProcessIdToSessionId(std::process::id(), &mut id) }
                        .map_err(io::Error::other)?;
                    if owner.is_some() || id != 0 || !session::system()? {
                        return Err(io::Error::other(
                            "Machine EXE removal requires noninteractive SYSTEM",
                        ));
                    }
                }
            }
            Ok(Self { scope, owner })
        }

        pub(crate) fn spawn(&self, product: Product, exe: &Path) -> io::Result<Process> {
            if !exe.is_absolute() || exe.parent().is_none() {
                return Err(io::Error::other("Invalid vendor uninstaller path"));
            }
            if let Some(owner) = self.owner {
                return owner.spawn(exe, product).map(Process::Owner);
            }
            Command::new(exe)
                .args(product.args(self.scope))
                .current_dir(exe.parent().unwrap())
                .creation_flags(CREATE_NO_WINDOW.0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map(Process::Current)
        }
    }
}

#[cfg(test)]
#[test]
fn only_the_builtin_operation_selects_the_switches() {
    for scope in [Scope::Machine, Scope::Owner] {
        assert_eq!(Product::Wps.args(scope), ["/S"]);
    }
    assert_eq!(Product::WebCompanion.args(Scope::Machine), ["--uninstall"]);
    assert_eq!(
        Product::WebCompanion.args(Scope::Owner),
        ["--uninstall", "--nonadmin"]
    );
}
