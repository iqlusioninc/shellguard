//! Start one program inside a job object, with only the handles it needs.

use crate::{check, fs::wide, identity, logon::Token, pty::PseudoConsole, wait::Waitable};
use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString, c_void},
    fs::File,
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::Child,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{
        GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        SetHandleInformation,
    },
    Security::{TOKEN_DUPLICATE, TOKEN_QUERY},
    Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType},
    System::{
        Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode},
        Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW,
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        },
        Threading::{
            CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
            DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
            InitializeProcThreadAttributeList, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
            UpdateProcThreadAttribute,
        },
    },
};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Report a crash as an exit code. Never stop for a dialog on a desktop that
/// nobody is watching, and keep our memory out of crash reports. Child
/// processes inherit this.
pub fn disable_error_dialogs() {
    // SAFETY: this only changes a process-wide flag.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
}

/// The variables a new process starts with. Names ignore case.
#[derive(Clone, Default)]
pub struct Environment(BTreeMap<String, (OsString, OsString)>);

impl Environment {
    /// Read what Windows gives this account at login. Nothing comes from the
    /// environment of the current process.
    pub fn login() -> io::Result<Self> {
        let token = identity::token(TOKEN_QUERY | TOKEN_DUPLICATE)?;
        Self::read(token.as_raw_handle())
    }

    /// Only the variables that Windows defines for every account.
    pub fn system() -> io::Result<Self> {
        Self::read(ptr::null_mut())
    }

    fn read(token: HANDLE) -> io::Result<Self> {
        let mut block = ptr::null_mut();
        // SAFETY: the token is open or null and the output is writable.
        check(unsafe { CreateEnvironmentBlock(&mut block, token, 0) })?;
        let mut variables = Self::default();
        let mut next = block.cast::<u16>().cast_const();
        // SAFETY: the block is a sequence of NUL-terminated strings that
        // ends with an empty one. We free it once, after the last read.
        unsafe {
            while *next != 0 {
                let len = (0..).take_while(|i| *next.add(*i) != 0).count();
                let entry = std::slice::from_raw_parts(next, len);
                // A leading '=' marks hidden per-drive directories.
                if let Some(at) = entry.iter().skip(1).position(|c| *c == u16::from(b'='))
                    && entry[0] != u16::from(b'=')
                {
                    variables.set(
                        OsString::from_wide(&entry[..at + 1]),
                        OsString::from_wide(&entry[at + 2..]),
                    );
                }
                next = next.add(len + 1);
            }
            DestroyEnvironmentBlock(block);
        }
        Ok(variables)
    }

    fn key(name: &OsStr) -> String {
        name.to_string_lossy().to_uppercase()
    }

    pub fn get(&self, name: &str) -> Option<&OsStr> {
        self.0
            .get(&Self::key(OsStr::new(name)))
            .map(|(_, value)| value.as_os_str())
    }

    pub fn set(&mut self, name: impl Into<OsString>, value: impl Into<OsString>) {
        let name = name.into();
        self.0.insert(Self::key(&name), (name, value.into()));
    }

    /// Keep only variables whose uppercase name satisfies `keep`.
    pub fn retain(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.0.retain(|key, _| keep(key));
    }

    fn block(&self) -> io::Result<Vec<u16>> {
        let mut block = Vec::new();
        for (name, value) in self.0.values() {
            let start = block.len();
            block.extend(name.encode_wide());
            block.push(u16::from(b'='));
            block.extend(value.encode_wide());
            if block[start..].contains(&0) {
                return Err(invalid("NUL in environment"));
            }
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        Ok(block)
    }
}

/// Find a native program. Look in `PATH` for a bare name and never in the
/// current directory. Refuse scripts, because Windows would pass a batch
/// file to `cmd.exe`, which parses the arguments a second time.
pub fn resolve(name: &OsStr, path: &OsStr, directory: &Path) -> io::Result<PathBuf> {
    let text = name
        .to_str()
        .ok_or_else(|| invalid("invalid program name"))?;
    // Windows drops trailing dots and spaces, which could hide `.bat`.
    if text.is_empty() || text.contains('\0') || text.ends_with(['.', ' ']) {
        return Err(invalid("invalid program name"));
    }
    let native = |p: &Path| {
        p.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("com"))
    };
    let mut names = Vec::new();
    if native(Path::new(text)) {
        names.push(text.to_owned());
    }
    names.push(format!("{text}.exe"));
    let directories: Vec<_> = if text.contains(['\\', '/', ':']) {
        vec![directory.to_owned()]
    } else {
        env::split_paths(path).filter(|p| p.is_absolute()).collect()
    };
    directories
        .iter()
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|path| native(path) && path.is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such native program"))
}

/// Quote arguments the way the Microsoft C runtime splits them. Programs
/// with their own rules, such as `cmd.exe`, see the quoted text.
fn command_line<S: AsRef<OsStr>>(program: &OsStr, args: &[S]) -> io::Result<Vec<u16>> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    let mut line = Vec::new();
    // The first word has no escapes, so it cannot contain a quote.
    line.push(QUOTE);
    line.extend(program.encode_wide());
    if line[1..].contains(&QUOTE) {
        return Err(invalid("quote in program name"));
    }
    line.push(QUOTE);
    for arg in args {
        let arg: Vec<u16> = arg.as_ref().encode_wide().collect();
        line.push(u16::from(b' '));
        let plain = !arg.is_empty()
            && !arg
                .iter()
                .any(|c| [b' ', b'\t', b'\n', 0x0b, b'"'].map(u16::from).contains(c));
        if plain {
            line.extend(arg);
            continue;
        }
        line.push(QUOTE);
        let mut slashes = 0;
        for c in arg {
            if c == QUOTE {
                // Double the run of backslashes, then escape the quote.
                line.extend(std::iter::repeat_n(BACKSLASH, slashes + 1));
            }
            slashes = if c == BACKSLASH { slashes + 1 } else { 0 };
            line.push(c);
        }
        line.extend(std::iter::repeat_n(BACKSLASH, slashes));
        line.push(QUOTE);
    }
    // CreateProcessW documents this limit, including the final NUL.
    if line.contains(&0) || line.len() >= 32_767 {
        return Err(invalid("unsupported argument"));
    }
    line.push(0);
    Ok(line)
}

/// Owns a process tree. Descendants cannot leave it. Windows kills them all
/// when the last handle closes, even if this process crashes.
pub struct Job(OwnedHandle);

impl Job {
    pub fn new() -> io::Result<Self> {
        // SAFETY: null attributes and a null name are valid.
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful call returned a new handle that we alone own.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(handle) });
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        // SAFETY: the structure has the type and size of this class.
        check(unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            )
        })?;
        Ok(job)
    }

    /// Add a running child. What it started before this stays outside.
    pub fn adopt(&self, child: &Child) -> io::Result<()> {
        // SAFETY: both handles are open with full access.
        check(unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), child.as_raw_handle()) })
    }

    /// Kill every process in the tree.
    pub fn terminate(&self) -> io::Result<()> {
        // SAFETY: the handle is open with full access.
        check(unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) })
    }

    /// Count the live processes in the tree.
    pub fn active(&self) -> io::Result<u32> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: the structure has the type and size of this class.
        check(unsafe {
            QueryInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&raw mut info).cast(),
                size_of_val(&info) as u32,
                ptr::null_mut(),
            )
        })?;
        Ok(info.ActiveProcesses)
    }
}

/// Storage for the attributes of one launch. Its values must outlive it.
struct Attributes(Vec<u64>);

impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: a null list asks only for the required size.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut size) };
        let mut list = vec![0; size.div_ceil(8)];
        // SAFETY: the storage is aligned and writable for `size` bytes.
        check(unsafe {
            InitializeProcThreadAttributeList(list.as_mut_ptr().cast(), count, 0, &mut size)
        })?;
        Ok(Self(list))
    }

    /// # Safety
    /// `value` must be valid for `attribute` and `size` and outlive `self`.
    unsafe fn set(&mut self, attribute: u32, value: *const c_void, size: usize) -> io::Result<()> {
        // SAFETY: the list is initialized and the caller vouches for the value.
        check(unsafe {
            UpdateProcThreadAttribute(
                self.0.as_mut_ptr().cast(),
                0,
                attribute as usize,
                value,
                size,
                ptr::null_mut(),
                ptr::null(),
            )
        })
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the constructor initialized the list.
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) }
    }
}

/// What the program uses for standard input, output and errors.
pub enum Stdio<'a> {
    Console(&'a PseudoConsole),
    Pipes([OwnedHandle; 3]),
}

/// One running program. Dropping this does not stop it.
pub struct Process(Waitable);

impl Process {
    /// Create the process as a member of `job` from its first instruction. An
    /// error means that nothing ran. No handle other than the three pipes
    /// reaches the program, and our copies of those are closed on return.
    pub fn spawn<S: AsRef<OsStr>>(
        program: &Path,
        args: &[S],
        environment: &Environment,
        directory: &Path,
        stdio: Stdio<'_>,
        job: &Job,
    ) -> io::Result<Self> {
        let (pipes, console) = match stdio {
            Stdio::Console(console) => (None, Some(console)),
            Stdio::Pipes(pipes) => (Some(pipes), None),
        };
        let handles = pipes.as_ref().map_or(&[][..], |pipes| &pipes[..]);
        let launch = Launch {
            program,
            args,
            environment,
            directory,
            job,
        };
        launch.start(None, console, handles)
    }

    /// Start `program` under the account of `token`. It gets no input and no
    /// output, except that errors go to `errors`. Pass on exactly `handles`,
    /// which it collects with [`inherited`]. This process keeps no copies.
    pub fn spawn_as<S: AsRef<OsStr>>(
        token: &Token,
        program: &Path,
        args: &[S],
        mut environment: Environment,
        handles: Vec<OwnedHandle>,
        errors: Option<OwnedHandle>,
        job: &Job,
    ) -> io::Result<Self> {
        let null = |write: bool| -> io::Result<OwnedHandle> {
            Ok(File::options()
                .read(!write)
                .write(write)
                .open("NUL")?
                .into())
        };
        let mut all = vec![null(false)?, null(true)?];
        all.push(match errors {
            Some(errors) => errors,
            None => null(true)?,
        });
        all.extend(handles);
        // Windows keeps the numeric values of inherited handles.
        let list: Vec<_> = all[3..]
            .iter()
            .map(|h| (h.as_raw_handle() as usize).to_string())
            .collect();
        environment.set(HANDLES, list.join(","));
        let root = environment
            .get("SystemRoot")
            .ok_or_else(|| invalid("no system directory"))?;
        let directory = Path::new(root).join("System32");
        let launch = Launch {
            program,
            args,
            environment: &environment,
            directory: &directory,
            job,
        };
        launch.start(Some(token), None, &all)
    }

    /// Signaled once the program has exited, and from then on.
    pub fn waitable(&self) -> &Waitable {
        &self.0
    }

    /// Return the exit code, if the program has exited. Ask the handle first,
    /// because 259 is both a legal code and the marker for "still running".
    pub fn try_wait(&self) -> io::Result<Option<u32>> {
        if crate::wait::any(&[&self.0], Some(Duration::ZERO))?.is_none() {
            return Ok(None);
        }
        let mut code = 0;
        // SAFETY: the handle is open with full access.
        check(unsafe { GetExitCodeProcess(self.0.raw(), &mut code) })?;
        Ok(Some(code))
    }
}

const HANDLES: &str = "SHELLGUARD_HANDLES";

/// Take the handles that [`Process::spawn_as`] passed to this process. This
/// works once, and only for the exact number of pipes. Call it before
/// anything else opens a handle.
pub fn inherited<const N: usize>() -> io::Result<[OwnedHandle; N]> {
    static TAKEN: AtomicBool = AtomicBool::new(false);
    if TAKEN.swap(true, Ordering::SeqCst) {
        return Err(invalid("inherited handles are already in use"));
    }
    let text = env::var(HANDLES).map_err(|_| invalid("start this role from the supervisor"))?;
    let mut values = Vec::new();
    for value in text.split(',') {
        let value: usize = value.parse().map_err(|_| invalid("invalid handle list"))?;
        let (raw, mut flags) = (value as HANDLE, 0);
        // Reject anything that this process opened itself. Such a handle is
        // never inheritable. Neither call changes a handle it rejects.
        // SAFETY: both functions accept any value and report a bad one.
        let valid = unsafe {
            GetHandleInformation(raw, &mut flags) != 0 && GetFileType(raw) == FILE_TYPE_PIPE
        };
        if !valid || flags & HANDLE_FLAG_INHERIT == 0 || values.contains(&value) {
            return Err(invalid("invalid inherited handle"));
        }
        values.push(value);
    }
    let values: [usize; N] = values
        .try_into()
        .map_err(|_| invalid("wrong number of inherited handles"))?;
    for value in values {
        // SAFETY: the handle is open. Nothing we start may inherit it.
        check(unsafe { SetHandleInformation(value as HANDLE, HANDLE_FLAG_INHERIT, 0) })?;
    }
    // SAFETY: the parent passed these distinct open handles to us alone, and
    // the flag above lets only one caller ever adopt them.
    Ok(values.map(|value| unsafe { OwnedHandle::from_raw_handle(value as HANDLE) }))
}

/// What both kinds of launch have in common.
struct Launch<'a, S> {
    program: &'a Path,
    args: &'a [S],
    environment: &'a Environment,
    directory: &'a Path,
    job: &'a Job,
}

impl<S: AsRef<OsStr>> Launch<'_, S> {
    /// The first three handles become the standard ones.
    fn start(
        &self,
        token: Option<&Token>,
        console: Option<&PseudoConsole>,
        passed: &[OwnedHandle],
    ) -> io::Result<Process> {
        let mut line = command_line(self.program.as_os_str(), self.args)?;
        let program = wide(self.program.as_os_str())?;
        let directory = wide(self.directory.as_os_str())?;
        let environment = self.environment.block()?;

        let jobs = [self.job.0.as_raw_handle()];
        let mut handles = Vec::new();
        for handle in passed {
            let raw = handle.as_raw_handle();
            // SAFETY: the handle is open. The list below limits which
            // inheritable handles this launch passes on.
            check(unsafe { SetHandleInformation(raw, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })?;
            handles.push(raw);
        }
        let mut attributes = Attributes::new(2)?;
        // SAFETY: `jobs`, `handles` and the pseudoconsole outlive `attributes`,
        // which is dropped at the end of this function before them.
        unsafe {
            attributes.set(
                PROC_THREAD_ATTRIBUTE_JOB_LIST,
                jobs.as_ptr().cast(),
                size_of_val(&jobs),
            )?;
            match console {
                // This attribute takes the handle itself, not its address.
                Some(console) => attributes.set(
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                    console.raw() as *const c_void,
                    size_of_val(&console.raw()),
                )?,
                None => attributes.set(
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    handles.as_ptr().cast(),
                    size_of_val(&handles[..]),
                )?,
            }
        }
        // For a console, invalid handles stop Windows from passing on our own
        // redirected standard handles. The program then opens the console.
        let standard = |i: usize| handles.get(i).copied().unwrap_or(INVALID_HANDLE_VALUE);
        // Another account cannot use our desktop. An empty name lets Windows
        // choose or create one for the new process.
        let mut desktop = [0u16];
        let startup = STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: size_of::<STARTUPINFOEXW>() as u32,
                dwFlags: STARTF_USESTDHANDLES,
                hStdInput: standard(0),
                hStdOutput: standard(1),
                hStdError: standard(2),
                lpDesktop: match token {
                    Some(_) => desktop.as_mut_ptr(),
                    None => ptr::null_mut(),
                },
                ..STARTUPINFOW::default()
            },
            lpAttributeList: attributes.0.as_mut_ptr().cast(),
        };
        let window = if console.is_none() {
            CREATE_NO_WINDOW
        } else {
            0
        };
        let flags = CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | window;
        let mut info = PROCESS_INFORMATION::default();
        // SAFETY: every string and block is NUL-terminated, the command line
        // is mutable, and the extended startup data outlives either call.
        // The token is open with the access that the second one needs.
        check(unsafe {
            match token {
                None => CreateProcessW(
                    program.as_ptr(),
                    line.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    console.is_none().into(),
                    flags,
                    environment.as_ptr().cast(),
                    directory.as_ptr(),
                    &raw const startup.StartupInfo,
                    &mut info,
                ),
                Some(token) => CreateProcessAsUserW(
                    token.raw(),
                    program.as_ptr(),
                    line.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    console.is_none().into(),
                    flags,
                    environment.as_ptr().cast(),
                    directory.as_ptr(),
                    &raw const startup.StartupInfo,
                    &mut info,
                ),
            }
        })?;
        // SAFETY: a successful call returned two new handles that we own.
        let (_thread, process) = unsafe {
            (
                OwnedHandle::from_raw_handle(info.hThread),
                Waitable::adopt(info.hProcess)?,
            )
        };
        Ok(Process(process))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pipe::{Reader, Writer},
        wait,
    };
    use std::{
        fs,
        io::{ErrorKind, Read, Write},
        time::Instant,
    };

    const LIMIT: Duration = Duration::from_secs(20);

    fn collect(mut reader: Reader, until: impl Fn(&[u8]) -> bool) -> io::Result<Vec<u8>> {
        gather(&mut reader, until)
    }

    fn gather(reader: &mut Reader, until: impl Fn(&[u8]) -> bool) -> io::Result<Vec<u8>> {
        let (mut all, mut buf) = (Vec::new(), [0; 512]);
        let end = Instant::now() + LIMIT;
        while !until(&all) {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => all.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let left = end.saturating_duration_since(Instant::now());
                    if let Some(ready) = reader.readiness()?
                        && wait::any(&[&ready], Some(left))?.is_none()
                    {
                        panic!("timed out after {:?}", String::from_utf8_lossy(&all));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(all)
    }

    fn setup() -> io::Result<(Environment, PathBuf, PathBuf)> {
        let env = Environment::login()?;
        let home = PathBuf::from(env.get("USERPROFILE").expect("home"));
        let cmd = resolve(OsStr::new("cmd"), env.get("PATH").expect("path"), &home)?;
        Ok((env, home, cmd))
    }

    fn token(name: &str) -> String {
        format!("test-{}-{name}", std::process::id())
    }

    type Started = (Process, Writer, Reader, Reader);

    fn piped(name: &str, args: &[&str], job: &Job) -> io::Result<Started> {
        let (env, home, cmd) = setup()?;
        let (stdin, a) = Writer::pair(&token(&format!("{name}-0")))?;
        let (stdout, b) = Reader::pair(&token(&format!("{name}-1")))?;
        let (stderr, c) = Reader::pair(&token(&format!("{name}-2")))?;
        let child = Process::spawn(&cmd, args, &env, &home, Stdio::Pipes([a, b, c]), job)?;
        Ok((child, stdin, stdout, stderr))
    }

    #[test]
    fn arguments_survive_the_standard_parser() -> io::Result<()> {
        let args = [
            "a", "", "b c", r"d\", r"e f\", r#"g"h"#, r#"i\"j"#, "k\\\\ l",
        ];
        let line = command_line(OsStr::new(r"C:\x y.exe"), &args)?;
        let text = String::from_utf16(&line[..line.len() - 1]).unwrap();
        assert_eq!(
            text,
            r#""C:\x y.exe" a "" "b c" d\ "e f\\" "g\"h" "i\\\"j" "k\\ l""#
        );
        assert!(command_line(OsStr::new("a\"b"), &args).is_err());
        assert!(command_line(OsStr::new("a"), &["x\0y"]).is_err());
        assert!(command_line(OsStr::new("a"), &["x".repeat(32_767)]).is_err());
        Ok(())
    }

    #[test]
    fn only_native_programs_resolve() -> io::Result<()> {
        let dir = env::temp_dir().join(token("resolve"));
        fs::create_dir_all(&dir)?;
        for name in ["script.bat", "both.cmd", "both.exe"] {
            fs::write(dir.join(name), "exit 0")?;
        }
        let find = |name: &str| resolve(OsStr::new(name), dir.as_os_str(), &dir);
        for name in [
            "script",
            "script.bat",
            "SCRIPT.BAT",
            "script.bat.",
            "",
            "none",
        ] {
            assert!(find(name).is_err(), "{name}");
        }
        assert_eq!(find("both")?, dir.join("both.exe"));
        assert_eq!(find(r".\both.exe")?, dir.join(r".\both.exe"));
        // A bare name must come from PATH, never from the directory.
        assert!(resolve(OsStr::new("both"), OsStr::new("."), &dir).is_err());

        // Text with an .exe name is not a program and starts nothing. Windows
        // can report it in a dialog that waits for a click, so do as sgd does.
        disable_error_dialogs();
        let (env, home, _) = setup()?;
        let (_, a) = Writer::pair(&token("text-0"))?;
        let (_, b) = Reader::pair(&token("text-1"))?;
        let (_, c) = Reader::pair(&token("text-2"))?;
        let job = Job::new()?;
        let stdio = Stdio::Pipes([a, b, c]);
        let none: [&str; 0] = [];
        assert!(Process::spawn(&find("both")?, &none, &env, &home, stdio, &job).is_err());
        assert_eq!(job.active()?, 0);
        fs::remove_dir_all(dir)
    }

    #[test]
    fn the_login_environment_ignores_ours() -> io::Result<()> {
        // Cargo sets this for every test it runs.
        let env = Environment::login()?;
        assert!(env.get("CARGO_MANIFEST_DIR").is_none());
        assert_eq!(env.get("systemroot"), env.get("SystemRoot"));
        assert!(env.get("SystemRoot").is_some());
        Ok(())
    }

    #[test]
    fn pipes_carry_separate_streams_and_the_exit_code() -> io::Result<()> {
        let job = Job::new()?;
        let script = "findstr x& echo err>&2& exit 300";
        let (child, mut stdin, stdout, stderr) = piped("streams", &["/d", "/c", script], &job)?;
        assert_eq!(child.try_wait()?, None);
        stdin.write_all(b"axb\r\nno\r\n")?;
        drop(stdin);
        assert_eq!(collect(stdout, |_| false)?, b"axb\r\n");
        assert_eq!(collect(stderr, |_| false)?.trim_ascii(), b"err");
        wait::any(&[child.waitable()], Some(LIMIT))?;
        assert_eq!(child.try_wait()?, Some(300));
        Ok(())
    }

    #[test]
    fn closing_the_job_kills_descendants() -> io::Result<()> {
        let job = Job::new()?;
        // The nested ping holds the output pipe open.
        let args = ["/d", "/c", "echo up& ping -n 60 127.0.0.1 >&2"];
        let (child, _stdin, mut stdout, stderr) = piped("tree", &args, &job)?;
        let mut byte = [0; 1];
        while stdout.read(&mut byte).is_err() {
            if let Some(ready) = stdout.readiness()? {
                assert!(wait::any(&[&ready], Some(LIMIT))?.is_some());
            }
        }
        let end = Instant::now() + LIMIT;
        while job.active()? < 2 {
            assert!(Instant::now() < end, "ping did not start");
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(job);
        assert!(wait::any(&[child.waitable()], Some(LIMIT))?.is_some());
        collect(stderr, |_| false)?;
        Ok(())
    }

    #[test]
    fn ctrl_c_works_even_if_this_process_ignores_it() -> io::Result<()> {
        use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
        let (env, home, _) = setup()?;
        let ping = resolve(OsStr::new("ping"), env.get("PATH").expect("path"), &home)?;
        let (mut keys, input) = Writer::pair(&token("interrupt-in"))?;
        let (mut screen, output) = Reader::pair(&token("interrupt-out"))?;
        // SAFETY: a null handler only sets this process-wide flag.
        check(unsafe { SetConsoleCtrlHandler(None, 1) })?;
        let console = PseudoConsole::new(80, 24, input, output)?;
        let job = Job::new()?;
        let args = ["-n", "60", "127.0.0.1"];
        let child = Process::spawn(&ping, &args, &env, &home, Stdio::Console(&console), &job)?;
        // The address appears in the header and then in each reply.
        let text = b"127.0.0.1";
        let replied = |all: &[u8]| all.windows(text.len()).filter(|w| w == text).count() >= 3;
        assert!(replied(&gather(&mut screen, replied)?));
        keys.write_all(b"\x03")?;
        let interrupted = wait::any(&[child.waitable()], Some(LIMIT))?.is_some();
        job.terminate()?;
        drop(console);
        assert!(interrupted, "Ctrl-C did not stop ping");
        Ok(())
    }

    #[test]
    fn a_console_program_draws_on_the_pseudoconsole() -> io::Result<()> {
        let (env, home, cmd) = setup()?;
        let (mut keys, input) = Writer::pair(&token("console-in"))?;
        let (screen, output) = Reader::pair(&token("console-out"))?;
        let console = PseudoConsole::new(80, 24, input, output)?;
        let job = Job::new()?;
        let args = ["/d", "/q"];
        let child = Process::spawn(&cmd, &args, &env, &home, Stdio::Console(&console), &job)?;
        // The typed text differs from the output, so an echo cannot match.
        keys.write_all(b"set /a 1200+34\r")?;
        let seen = collect(screen, |all| all.windows(4).any(|w| w == b"1234"))?;
        assert!(seen.windows(4).any(|w| w == b"1234"));
        assert_eq!(job.active()?, 1);
        console.resize(100, 30)?;
        job.terminate()?;
        assert!(wait::any(&[child.waitable()], Some(LIMIT))?.is_some());
        drop(console);
        Ok(())
    }
}
