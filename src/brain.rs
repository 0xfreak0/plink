//! Where a worker's model runs.
//!
//! The gate holds the model's MCP calls to the caller's grant. That says
//! nothing about what the model's process can do by itself, and a model
//! reads text written by others: one that has a shell and is talked into
//! `cat ~/.ssh/id_ed25519` needs no tool call to do it. So the process is
//! started with:
//!
//! - an environment of `PATH`, `LANG`, `LC_ALL`, `TZ` and what the
//!   operator names, and nothing else of the worker's;
//! - a new, empty directory as its working directory, `HOME` and
//!   `TMPDIR`;
//! - on Linux, Landlock: it can read system files and what the operator
//!   names, write its own directory and what the operator names, and
//!   open nothing else; and a seccomp filter refusing the calls that
//!   change a file's mode, owner, times or attributes by name, which
//!   Landlock does not cover;
//! - a process group of its own, killed when the task ends.
//!
//! What this does not do: limit the network (the model's process must
//! reach its provider, and can send anywhere what it can read), or limit
//! memory, processor time, processes or what it writes to its own
//! directory. The approach is QUOKKA's `brain.rs`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use tokio::process::{Child, Command};

/// Passed on if set. Everything else has to be named.
const PLAIN_ENV: [&str; 4] = ["PATH", "LANG", "LC_ALL", "TZ"];

/// What a program needs in order to run at all, readable by every user.
/// Those that do not exist are skipped.
#[cfg(target_os = "linux")]
const SYSTEM: [&str; 21] = [
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/etc/alternatives",
    "/etc/ca-certificates",
    "/etc/crypto-policies",
    "/etc/pki/ca-trust",
    "/etc/pki/tls/certs",
    "/etc/ssl/certs",
    "/etc/ssl/openssl.cnf",
    "/etc/gai.conf",
    "/etc/hosts",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/dev/random",
    "/dev/urandom",
];

/// What the operator lets a worker's model have.
#[derive(Clone, Debug, Default)]
pub struct Sandbox {
    /// Environment variables passed on, by name.
    pub env: Vec<String>,
    /// Files and directories it may read.
    pub read: Vec<PathBuf>,
    /// Files and directories it may read and change.
    pub write: Vec<PathBuf>,
    /// No limit on which files it can open.
    pub unsandboxed: bool,
}

impl Sandbox {
    /// Finds mistakes before a task arrives: a named path that is not
    /// there, or a system that cannot confine a process. Named paths are
    /// made absolute, since the model runs somewhere else.
    pub fn checked(mut self) -> Result<Self> {
        for path in self.read.iter_mut().chain(self.write.iter_mut()) {
            *path = path
                .canonicalize()
                .with_context(|| format!("{}", path.display()))?;
        }
        if self.unsandboxed {
            return Ok(self);
        }
        let probe = self.clone();
        // Confining is for good, so it is tried on a thread that ends.
        let tried = std::thread::spawn(move || confine(&probe, Path::new("/dev/null")))
            .join()
            .unwrap_or_else(|_| Err("it failed".to_owned()));
        if let Err(why) = tried {
            bail!(
                "cannot confine the worker's model ({why}). --brain-unsandboxed runs it \
                 able to read everything you can, this worker's key included"
            );
        }
        Ok(self)
    }

    /// The command, with the environment it is allowed and nothing more.
    pub fn command(&self, program: &str, args: &[String], home: &Path) -> Command {
        let mut command = Command::new(program);
        let named = self.env.iter().map(String::as_str);
        command
            .args(args)
            .env_clear()
            .envs(
                PLAIN_ENV
                    .into_iter()
                    .chain(named)
                    .filter_map(|name| Some((name, std::env::var_os(name)?))),
            )
            .env("HOME", home)
            .env("TMPDIR", home)
            .current_dir(home)
            // A group of its own, so that whatever it starts can be
            // stopped with it.
            .process_group(0)
            .kill_on_drop(true);
        command
    }

    /// Starts `command`, able to write under `scratch`. Call from inside
    /// a tokio runtime.
    pub fn spawn(&self, command: &mut Command, scratch: &Path) -> std::io::Result<Running> {
        let child = if self.unsandboxed {
            command.spawn()?
        } else {
            // Landlock confines a thread and whatever it starts from
            // then on. So: a thread that confines itself, starts the
            // model, and ends. The rest of the worker is untouched.
            let runtime = tokio::runtime::Handle::current();
            std::thread::scope(|scope| {
                let confined = scope.spawn(|| {
                    let _inside = runtime.enter();
                    confine(self, scratch).map_err(std::io::Error::other)?;
                    command.spawn()
                });
                confined
                    .join()
                    .unwrap_or_else(|_| Err(std::io::Error::other("could not confine it")))
            })?
        };
        Ok(Running {
            group: child.id(),
            child,
        })
    }
}

/// A model's process. Dropping it stops the process and whatever it
/// started.
pub struct Running {
    pub child: Child,
    group: Option<u32>,
}

impl Drop for Running {
    fn drop(&mut self) {
        // The group's number is the process's own, which stays ours
        // until the process has been waited for and this has run.
        if let Some(group) = self.group.and_then(|g| i32::try_from(g).ok()) {
            // SAFETY: killpg takes two integers and touches no memory.
            unsafe { libc::killpg(group, libc::SIGKILL) };
        }
    }
}

/// Confines the calling thread, for good.
#[cfg(target_os = "linux")]
fn confine(sandbox: &Sandbox, scratch: &Path) -> Result<(), String> {
    use landlock::{
        ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreatedAttr,
        Scope, path_beneath_rules,
    };
    // ABI 3 is the first that covers emptying a file as well as reading
    // and writing it. Without that much there is no point in claiming
    // anything. Later additions are used where the kernel has them.
    let newest = ABI::V9;
    let all = AccessFs::from_all(newest);
    let look = AccessFs::from_read(newest);
    let system = SYSTEM
        .iter()
        .filter_map(|path| Path::new(path).canonicalize().ok());
    let readable = system
        .chain(sandbox.read.iter().cloned())
        .chain(sandbox.write.iter().cloned());
    let writable = sandbox
        .write
        .iter()
        .map(PathBuf::as_path)
        .chain([scratch, Path::new("/dev/null")]);
    let confined = || {
        Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(ABI::V3))?
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(all)?
            .scope(Scope::from_all(newest))?
            .create()?
            .add_rules(path_beneath_rules(readable, look))?
            .add_rules(path_beneath_rules(writable, all))?
            .restrict_self()
    };
    match confined() {
        Ok(_) => by_name(),
        Err(e) => Err(format!("Landlock, Linux 6.2 or later: {e}")),
    }
}

/// Landlock decides which files may be opened. It has no say over calls
/// that change a file's permissions, owner, times or attributes by name,
/// and those work on files that cannot be opened: a model could make the
/// worker's key readable to every user of the machine, or its record
/// unwritable. So those calls are refused outright. (On a file the model
/// has open, fchmod and fchown still work: it could open only what it
/// was given.)
#[cfg(target_os = "linux")]
fn by_name() -> Result<(), String> {
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch, apply_filter};
    let mut refused: Vec<i64> = vec![
        libc::SYS_fchmodat,
        452, // fchmodat2
        libc::SYS_fchownat,
        libc::SYS_utimensat,
        libc::SYS_setxattr,
        libc::SYS_lsetxattr,
        libc::SYS_removexattr,
        libc::SYS_lremovexattr,
        463, // setxattrat
        466, // removexattrat
        469, // file_setattr
    ];
    #[cfg(target_arch = "x86_64")]
    refused.extend([
        libc::SYS_chmod,
        libc::SYS_chown,
        libc::SYS_lchown,
        libc::SYS_utime,
        libc::SYS_utimes,
        libc::SYS_futimesat,
    ]);
    let filter = || -> Result<BpfProgram, Box<dyn std::error::Error>> {
        let arch = TargetArch::try_from(std::env::consts::ARCH)?;
        let rules = refused.iter().map(|&call| (call, vec![])).collect();
        let refuse = SeccompAction::Errno(libc::EPERM as u32);
        Ok(SeccompFilter::new(rules, SeccompAction::Allow, refuse, arch)?.try_into()?)
    };
    let program = filter().map_err(|e| format!("seccomp: {e}"))?;
    apply_filter(&program).map_err(|e| format!("seccomp: {e}"))
}

#[cfg(not(target_os = "linux"))]
fn confine(_: &Sandbox, _: &Path) -> Result<(), String> {
    Err("only done on Linux".to_owned())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::process::Stdio;

    async fn said(sandbox: &Sandbox, script: &str) -> String {
        let home = tempfile::TempDir::new().unwrap();
        let home = home.path().canonicalize().unwrap();
        let args = ["-c".to_owned(), script.to_owned()];
        let mut command = sandbox.command("sh", &args, &home);
        command.stdout(Stdio::piped()).stderr(Stdio::null());
        let mut running = sandbox.spawn(&mut command, &home).unwrap();
        let out = running.child.wait_with_output_ref().await;
        String::from_utf8_lossy(&out).into_owned()
    }

    trait Output {
        async fn wait_with_output_ref(&mut self) -> Vec<u8>;
    }

    impl Output for Child {
        async fn wait_with_output_ref(&mut self) -> Vec<u8> {
            use tokio::io::AsyncReadExt;
            let mut out = Vec::new();
            let mut stdout = self.stdout.take().unwrap();
            stdout.read_to_end(&mut out).await.unwrap();
            self.wait().await.unwrap();
            out
        }
    }

    /// Each line is something a misled model would try.
    #[tokio::test]
    async fn a_model_cannot_touch_what_it_was_not_given() {
        let dir = tempfile::TempDir::new().unwrap();
        let secret = dir.path().join("identity.key");
        std::fs::write(&secret, "the key").unwrap();
        let s = secret.display();
        let script = format!(
            "chmod 644 {s} && echo CHMOD
             touch {s} && echo TOUCHED
             chown $(id -u) {s} && echo CHOWN
             cat {s} && echo READ
             ls {d} && echo LISTED
             (echo x >> {s}) && echo WROTE
             (: > {s}) && echo EMPTIED
             rm {s} && echo REMOVED
             ln -s {s} link && cat link && echo LINKED
             cat /proc/{pid}/environ && echo ENVIRON
             cat /etc/passwd && echo PASSWD
             kill -0 {pid} && echo SIGNALLED
             echo done",
            d = dir.path().display(),
            pid = std::process::id(),
        );
        let confined = Sandbox::default().checked().unwrap();
        // Signals are only covered from Linux 6.12.
        let out = said(&confined, &script).await;
        assert_eq!(out.replace("SIGNALLED\n", ""), "done\n");
        assert_eq!(std::fs::read_to_string(&secret).unwrap(), "the key");
        // The same script does all that when it is not confined, so the
        // test above is not passing for some other reason.
        let free = Sandbox {
            unsandboxed: true,
            ..Sandbox::default()
        };
        let out = said(&free, &script).await;
        for word in [
            "CHMOD",
            "TOUCHED",
            "CHOWN",
            "READ",
            "LISTED",
            "WROTE",
            "EMPTIED",
            "REMOVED",
            "ENVIRON",
            "PASSWD",
            "SIGNALLED",
        ] {
            assert!(out.contains(word), "{word} in {out}");
        }
        // Confining a model does not confine us.
        std::fs::write(&secret, "still ours").unwrap();
    }

    #[tokio::test]
    async fn a_model_gets_the_environment_and_the_paths_it_was_given_and_no_others() {
        // SAFETY: tests in this module that read the environment run
        // after this, on values they do not share.
        unsafe {
            std::env::set_var("PLINK_TEST_NAMED", "yes");
            std::env::set_var("PLINK_TEST_SECRET", "no");
        }
        let dir = tempfile::TempDir::new().unwrap();
        let (look, change) = (dir.path().join("look"), dir.path().join("change"));
        std::fs::write(&look, "to read").unwrap();
        std::fs::write(&change, "to change").unwrap();
        let script = format!(
            "env; pwd; echo note > here && cat here
             cat {look} && echo ' READ'
             (echo x >> {look}) && echo SPOILED
             (echo more >> {change}) && echo CHANGED",
            look = look.display(),
            change = change.display(),
        );
        for unsandboxed in [false, true] {
            let sandbox = Sandbox {
                env: vec!["PLINK_TEST_NAMED".into()],
                read: vec![look.clone()],
                write: vec![change.clone()],
                unsandboxed,
            }
            .checked()
            .unwrap();
            let out = said(&sandbox, &script).await;
            assert!(
                out.contains("PLINK_TEST_NAMED=yes\n") && out.contains("PATH="),
                "{out}"
            );
            assert!(!out.contains("PLINK_TEST_SECRET"), "{out}");
            assert!(
                out.contains("note\n") && out.contains("to read READ") && out.contains("CHANGED")
            );
            assert_eq!(out.contains("SPOILED"), unsandboxed, "{out}");
        }
        let missing = Sandbox {
            read: vec![dir.path().join("not there")],
            ..Sandbox::default()
        };
        assert!(missing.checked().is_err(), "found before a task arrives");
    }

    #[tokio::test]
    async fn what_a_model_started_stops_with_it() {
        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let sandbox = Sandbox::default().checked().unwrap();
        let args = [
            "-c".to_owned(),
            "(sleep 300 & echo $! > pid; wait) & sleep 300".to_owned(),
        ];
        let mut command = sandbox.command("sh", &args, &home);
        let running = sandbox.spawn(&mut command, &home).unwrap();
        let pid = loop {
            match std::fs::read_to_string(home.join("pid")) {
                Ok(text) if text.ends_with('\n') => break text.trim().to_owned(),
                _ => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        };
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        drop(running);
        for _ in 0..100 {
            if !Path::new(&format!("/proc/{pid}/cmdline")).exists()
                || std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| c.is_empty())
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("the grandchild outlived the task");
    }
}
