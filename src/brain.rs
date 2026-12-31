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
//! - a session and a process group of its own, with no terminal, killed
//!   when the task ends. On Linux the model is also killed if the worker
//!   dies first.
//!
//! What this does not do: limit the network (the model's process must
//! reach its provider, and can send anywhere what it can read), or limit
//! memory, processor time, processes or what it writes to its own
//! directory. On a kernel older than Landlock's ninth version it does not
//! keep the model from Unix sockets either: see `unconfined`. The
//! approach is QUOKKA's `brain.rs`.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};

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
    ///
    /// Says once, on standard error, what this kernel is too old to keep
    /// a model from.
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
        let tried = std::thread::spawn(move || tried(&probe))
            .join()
            .unwrap_or_else(|_| Err("it failed".to_owned()));
        if let Err(why) = tried {
            bail!(
                "cannot confine the worker's model ({why}). --brain-unsandboxed runs it \
                 able to read everything you can, this worker's key included"
            );
        }
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            let abi = landlock_abi();
            let gaps = unconfined(abi);
            if !gaps.is_empty() {
                eprintln!(
                    "plink: this kernel (Landlock ABI {abi}) does not keep the worker's model \
                     from: {}",
                    gaps.join("; ")
                );
            }
        });
        Ok(self)
    }

    /// The command, with the environment it is allowed and nothing more.
    /// Nothing of the worker's is passed on as standard input, output or
    /// error either: whoever wants one of them asks for a pipe.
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
            // The worker's standard error is often the operator's
            // terminal, which a model could read keystrokes from.
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        command
    }

    /// Starts `command`, able to write under `scratch`. Call from inside
    /// a tokio runtime.
    ///
    /// The model leads a session of its own: it has no terminal, and its
    /// process group is the one `Running` stops.
    pub fn spawn(&self, mut command: Command, scratch: &Path) -> io::Result<Running> {
        let filters = if self.unsandboxed {
            None
        } else {
            Some(Filters::new().map_err(io::Error::other)?)
        };
        // SAFETY: between fork and exec `lead` makes system calls and
        // nothing else: it takes no lock and allocates nothing.
        unsafe { command.pre_exec(move || lead(filters.as_ref())) };
        let (sandbox, scratch) = (self.clone(), scratch.to_owned());
        let runtime = tokio::runtime::Handle::current();
        let (started, start) = std::sync::mpsc::channel();
        let (keeper, kept) = std::sync::mpsc::channel::<()>();
        // Landlock confines a thread and whatever it starts from then
        // on. So: a thread that confines itself and starts the model.
        // The rest of the worker is untouched. The thread then stays for
        // as long as the model is wanted, because the kernel stops the
        // model when the thread that started it ends, which is also what
        // stops it when the worker is killed.
        std::thread::Builder::new()
            .name("plink-model".to_owned())
            .spawn(move || {
                let _inside = runtime.enter();
                let child = if sandbox.unsandboxed {
                    command.spawn()
                } else {
                    confine(&sandbox, &scratch)
                        .map_err(io::Error::other)
                        .and_then(|()| command.spawn())
                };
                drop(command);
                let running = child.is_ok();
                if started.send(child).is_ok() && running {
                    // Ends when `Running` is dropped.
                    let _ = kept.recv();
                }
            })?;
        let child = start
            .recv()
            .map_err(|_| io::Error::other("could not confine it"))??;
        Ok(Running {
            child,
            _keeper: keeper,
        })
    }
}

/// What a model's process does first, before it is the model's program.
fn lead(filters: Option<&Filters>) -> io::Result<()> {
    // SAFETY: setsid takes no arguments and touches no memory.
    if unsafe { libc::setsid() } < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl with this option takes one integer.
        let set = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) };
        if set < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    filters.map_or(Ok(()), Filters::apply)
}

/// A model's process. Dropping it stops the process and whatever it
/// started.
pub struct Running {
    pub child: Child,
    /// Held by the thread that started the model, which ends with this.
    _keeper: std::sync::mpsc::Sender<()>,
}

impl Running {
    /// Stops the model and whatever it started that still runs.
    ///
    /// The group's number is the model's own process ID. That number is
    /// the model's for as long as nobody has waited for it, so nothing is
    /// sent once the model has been waited for: by then the number may be
    /// some other group's.
    pub fn stop(&mut self) {
        if let Some(group) = self.child.id().and_then(|g| i32::try_from(g).ok()) {
            // SAFETY: killpg takes two integers and touches no memory.
            unsafe { libc::killpg(group, libc::SIGKILL) };
        }
    }

    /// Waits for the model to end, stops what it left running, and only
    /// then gives up its process ID. Use this, not `child.wait()`.
    pub async fn finished(&mut self) -> io::Result<ExitStatus> {
        if let Some(pid) = self.child.id() {
            // If this is dropped first, the model is killed by the drop
            // and the wait below ends with it.
            let _ = tokio::task::spawn_blocking(move || wait_unreaped(pid)).await;
        }
        self.stop();
        self.child.wait().await
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Returns when the process has ended, leaving it to be waited for.
fn wait_unreaped(pid: u32) {
    loop {
        // SAFETY: siginfo_t is plain data, valid when zeroed, and waitid
        // writes to nothing else.
        let done = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if done == 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return;
        }
    }
}

/// The version of Landlock this kernel speaks; zero or less for none.
#[cfg(target_os = "linux")]
pub fn landlock_abi() -> i64 {
    const VERSION: libc::c_uint = 1; // LANDLOCK_CREATE_RULESET_VERSION
    // SAFETY: with this flag the call reads no memory and makes nothing.
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            VERSION,
        ) as i64
    }
}

#[cfg(not(target_os = "linux"))]
pub fn landlock_abi() -> i64 {
    0
}

/// What a confined model can still reach on a kernel whose Landlock is
/// version `abi`, beyond what the module says of every kernel. Empty from
/// version 9.
pub fn unconfined(abi: i64) -> Vec<&'static str> {
    let mut gaps = Vec::new();
    if abi < 9 {
        gaps.push(
            "Unix sockets named by a path that your file permissions let it use, such as \
             your session bus, an ssh-agent or Docker's socket (needs Linux 7.1)",
        );
    }
    if abi < 6 {
        gaps.push(
            "abstract Unix sockets, and sending signals to your other processes \
             (needs Linux 6.12)",
        );
    }
    gaps
}

#[cfg(target_os = "linux")]
fn tried(sandbox: &Sandbox) -> Result<(), String> {
    confine(sandbox, Path::new("/dev/null"))?;
    Filters::new()?.apply().map_err(|e| format!("seccomp: {e}"))
}

#[cfg(not(target_os = "linux"))]
fn tried(sandbox: &Sandbox) -> Result<(), String> {
    confine(sandbox, Path::new("/dev/null"))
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
    // anything. Later additions are used where the kernel has them, and
    // `unconfined` says what is missing where it does not.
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
        Ok(_) => Ok(()),
        Err(e) => Err(format!("Landlock, Linux 6.2 or later: {e}")),
    }
}

#[cfg(not(target_os = "linux"))]
fn confine(_: &Sandbox, _: &Path) -> Result<(), String> {
    Err("only done on Linux".to_owned())
}

/// The seccomp filters a confined model starts under.
///
/// Landlock decides which files may be opened. It has no say over calls
/// that change a file's permissions, owner, times or attributes by name,
/// and those work on files that cannot be opened: a model could make the
/// worker's key readable to every user of the machine, or its record
/// unwritable. So those calls are refused outright. (On a file the model
/// has open, fchmod and fchown still work: it could open only what it
/// was given.) io_uring is refused with them, because it can do the same
/// things under other names.
///
/// A process that asks for a session or a process group of its own is
/// told it has one and is left where it is. Otherwise it would be out of
/// reach when the task ends.
#[cfg(target_os = "linux")]
struct Filters(Vec<seccompiler::BpfProgram>);

#[cfg(target_os = "linux")]
impl Filters {
    fn new() -> Result<Self, String> {
        use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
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
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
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
        let stay = [libc::SYS_setsid, libc::SYS_setpgid];
        let filter = |calls: &[i64],
                      action: SeccompAction|
         -> Result<BpfProgram, Box<dyn std::error::Error>> {
            let arch = TargetArch::try_from(std::env::consts::ARCH)?;
            let rules = calls.iter().map(|&call| (call, vec![])).collect();
            Ok(SeccompFilter::new(rules, SeccompAction::Allow, action, arch)?.try_into()?)
        };
        let build =
            |calls: &[i64], action| filter(calls, action).map_err(|e| format!("seccomp: {e}"));
        let mut programs = vec![
            build(&refused, SeccompAction::Errno(libc::EPERM as u32))?,
            // Errno 0: the call is not made and reports success.
            build(&stay, SeccompAction::Errno(0))?,
        ];
        // The filters above know a call by its number. On x86-64 the
        // same calls have a second set of numbers, the x32 ones, which a
        // 64-bit program may use where the kernel was built with them.
        #[cfg(target_arch = "x86_64")]
        {
            use seccompiler::sock_filter;
            const X32: u32 = 0x4000_0000;
            const ERRNO: u32 = 0x0005_0000; // SECCOMP_RET_ERRNO
            const ALLOW: u32 = 0x7fff_0000; // SECCOMP_RET_ALLOW
            let op = |code, jt, jf, k| sock_filter { code, jt, jf, k };
            programs.push(vec![
                op(0x20, 0, 0, 0),   // load the call's number
                op(0x35, 0, 1, X32), // at or above the x32 numbers?
                op(0x06, 0, 0, ERRNO | libc::ENOSYS as u32),
                op(0x06, 0, 0, ALLOW),
            ]);
        }
        Ok(Self(programs))
    }

    /// Puts the calling thread under the filters, for good.
    fn apply(&self) -> io::Result<()> {
        for program in &self.0 {
            // Called between fork and exec, so no error is built here.
            seccompiler::apply_filter(program)
                .map_err(|_| io::Error::from(io::ErrorKind::PermissionDenied))?;
        }
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
struct Filters;

#[cfg(not(target_os = "linux"))]
impl Filters {
    fn new() -> Result<Self, String> {
        Err("only done on Linux".to_owned())
    }

    fn apply(&self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    async fn said(sandbox: &Sandbox, script: &str) -> String {
        let home = tempfile::TempDir::new().unwrap();
        let home = home.path().canonicalize().unwrap();
        let args = ["-c".to_owned(), script.to_owned()];
        let mut command = sandbox.command("sh", &args, &home);
        command.stdout(Stdio::piped());
        let mut running = sandbox.spawn(command, &home).unwrap();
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
        let command = sandbox.command("sh", &args, &home);
        let running = sandbox.spawn(command, &home).unwrap();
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

    async fn gone(pid: &str) -> bool {
        for _ in 0..100 {
            if !Path::new(&format!("/proc/{pid}/cmdline")).exists()
                || std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| c.is_empty())
            {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        false
    }

    /// `setsid` is how a program puts itself beyond the reach of a signal
    /// sent to its group.
    #[tokio::test]
    async fn a_process_that_asks_for_its_own_session_still_stops_with_the_task() {
        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let sandbox = Sandbox::default().checked().unwrap();
        let args = [
            "-c".to_owned(),
            "setsid sh -c 'echo $$ > pid; exec sleep 300' & sleep 300".to_owned(),
        ];
        let command = sandbox.command("sh", &args, &home);
        let running = sandbox.spawn(command, &home).unwrap();
        let pid = loop {
            match std::fs::read_to_string(home.join("pid")) {
                Ok(text) if text.ends_with('\n') => break text.trim().to_owned(),
                _ => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        };
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        drop(running);
        assert!(gone(&pid).await, "it left the group and outlived the task");
    }

    /// The worker's standard error is often the operator's terminal.
    #[tokio::test]
    async fn a_model_has_no_terminal_and_none_of_the_workers_streams() {
        let script = "readlink /proc/self/fd/0 /proc/self/fd/2
             read -r pid comm state ppid pgrp sid rest < /proc/self/stat
             [ \"$pid\" = \"$sid\" ] && echo LEADS
             (: < /dev/tty) 2>/dev/null && echo TTY
             echo done";
        for unsandboxed in [false, true] {
            let sandbox = Sandbox {
                read: vec!["/proc".into()],
                unsandboxed,
                ..Sandbox::default()
            }
            .checked()
            .unwrap();
            let out = said(&sandbox, script).await;
            assert_eq!(out, "/dev/null\n/dev/null\nLEADS\ndone\n");
        }
    }

    /// A model that has ended is waited for only after what it started
    /// is stopped, and its exit is still reported as it was.
    #[tokio::test]
    async fn what_a_model_left_running_is_stopped_before_it_is_waited_for() {
        let dir = tempfile::TempDir::new().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let sandbox = Sandbox::default().checked().unwrap();
        let args = [
            "-c".to_owned(),
            "sleep 300 & echo $! > pid; exit 3".to_owned(),
        ];
        let command = sandbox.command("sh", &args, &home);
        let mut running = sandbox.spawn(command, &home).unwrap();
        let status = running.finished().await.unwrap();
        assert_eq!(status.code(), Some(3));
        let pid = std::fs::read_to_string(home.join("pid")).unwrap();
        assert!(gone(pid.trim()).await, "what it started is still running");
    }

    #[test]
    fn an_old_kernel_is_said_to_leave_unix_sockets_open() {
        assert!(unconfined(3).iter().any(|gap| gap.contains("Unix sockets")));
        assert_eq!(unconfined(3).len(), 2);
        assert_eq!(unconfined(6).len(), 1);
        assert!(unconfined(9).is_empty());
        assert!(landlock_abi() >= 3, "checked() passed, so there is one");
    }
}
