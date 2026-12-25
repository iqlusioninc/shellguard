//! Obtain the identity of a local account in order to start a process as it.

use crate::{
    check,
    fs::{invalid, wide},
    identity::{self, User},
};
use std::{
    ffi::OsStr,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, LUID},
    Security::{
        AllocateLocallyUniqueId,
        Authentication::Identity::{
            LSA_STRING, LSA_UNICODE_STRING, LsaDeregisterLogonProcess, LsaFreeReturnBuffer,
            LsaLogonUser, LsaLookupAuthenticationPackage, LsaNtStatusToWinError,
            LsaRegisterLogonProcess, MSV1_0_S4U_LOGON, MsV1_0S4ULogon, SECURITY_LOGON_TYPE,
        },
        DuplicateTokenEx, QUOTA_LIMITS, SecurityImpersonation, TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_IMPERSONATE,
        TOKEN_QUERY, TOKEN_SOURCE, TokenPrimary,
    },
    UI::Shell::{LoadUserProfileW, PROFILEINFOW, UnloadUserProfile},
};

const PACKAGE: &[u8] = b"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0";
// A network logon needs no right to log on interactively or as a service.
const NETWORK_LOGON: SECURITY_LOGON_TYPE = SECURITY_LOGON_TYPE(3);
// Do not open a dialog on a desktop that nobody sees.
const PI_NOUI: u32 = 1;

fn status(code: i32) -> io::Result<()> {
    if code >= 0 {
        return Ok(());
    }
    // SAFETY: this function only translates a number.
    let error = unsafe { LsaNtStatusToWinError(code) };
    Err(io::Error::from_raw_os_error(error as i32))
}

fn counted(text: &'static [u8]) -> LSA_STRING {
    LSA_STRING {
        Length: text.len() as u16,
        MaximumLength: text.len() as u16,
        Buffer: text.as_ptr().cast_mut(),
    }
}

/// A connection to the local security authority as part of the system.
struct Authority(HANDLE);

impl Authority {
    fn connect() -> io::Result<Self> {
        let (name, mut handle, mut mode) = (counted(b"ShellGuard"), ptr::null_mut(), 0);
        // SAFETY: the name outlives the call and both outputs are writable.
        status(unsafe { LsaRegisterLogonProcess(&name, &mut handle, &mut mode) })?;
        Ok(Self(handle))
    }

    fn package(&self) -> io::Result<u32> {
        let (name, mut package) = (counted(PACKAGE), 0);
        // SAFETY: the connection is open and the output is writable.
        status(unsafe { LsaLookupAuthenticationPackage(self.0, &name, &mut package) })?;
        Ok(package)
    }
}

impl Drop for Authority {
    fn drop(&mut self) {
        // SAFETY: we own the connection and close it once.
        unsafe { LsaDeregisterLogonProcess(self.0) };
    }
}

/// The identity that a new process will run with.
pub struct Token(OwnedHandle);

const ACCESS: u32 = TOKEN_ASSIGN_PRIMARY
    | TOKEN_DUPLICATE
    | TOKEN_IMPERSONATE
    | TOKEN_QUERY
    | TOKEN_ADJUST_DEFAULT
    | TOKEN_ADJUST_SESSIONID;

impl Token {
    /// The account of this process.
    pub fn current() -> io::Result<Self> {
        identity::token(ACCESS).map(Self)
    }

    /// Log on a local account without a password. Windows allows this only
    /// to the SYSTEM account. The result has no network credentials.
    pub fn local(name: &str) -> io::Result<Self> {
        let plain = |c: char| !c.is_control() && !r#""/\[]:;|=,+*?<>@"#.contains(c);
        if name.is_empty() || name.len() > 64 || !name.chars().all(plain) {
            return Err(invalid("expected the plain name of a local account"));
        }
        let authority = Authority::connect()?;
        let package = authority.package()?;

        // One block holds the structure and the strings it points to.
        const HEAD: usize = size_of::<MSV1_0_S4U_LOGON>();
        let (user, machine) = (wide(OsStr::new(name))?, wide(OsStr::new("."))?);
        let bytes = HEAD + 2 * (user.len() + machine.len());
        let mut block = vec![0u64; bytes.div_ceil(8)];
        let base = block.as_mut_ptr().cast::<u8>();
        // SAFETY: the block is aligned and large enough for the structure
        // followed by both strings.
        unsafe {
            let place = |at: usize, text: &[u16]| {
                let buffer = base.add(at).cast::<u16>();
                buffer.copy_from_nonoverlapping(text.as_ptr(), text.len());
                // The lengths count bytes, without the final NUL.
                LSA_UNICODE_STRING {
                    Length: 2 * (text.len() - 1) as u16,
                    MaximumLength: 2 * text.len() as u16,
                    Buffer: buffer,
                }
            };
            base.cast::<MSV1_0_S4U_LOGON>().write(MSV1_0_S4U_LOGON {
                MessageType: MsV1_0S4ULogon,
                Flags: 0,
                UserPrincipalName: place(HEAD, &user),
                DomainName: place(HEAD + 2 * user.len(), &machine),
            });
        }

        let mut source = TOKEN_SOURCE {
            SourceName: b"shellgrd".map(|b| b as _),
            SourceIdentifier: LUID::default(),
        };
        // SAFETY: the output is writable.
        check(unsafe { AllocateLocallyUniqueId(&mut source.SourceIdentifier) })?;
        let origin = counted(b"ShellGuard");
        let (mut profile, mut profile_len) = (ptr::null_mut(), 0);
        let (mut id, mut token) = (LUID::default(), ptr::null_mut());
        let (mut quotas, mut detail) = (QUOTA_LIMITS::default(), 0);
        // SAFETY: the inputs outlive the call and every output is writable.
        let result = status(unsafe {
            LsaLogonUser(
                authority.0,
                &origin,
                NETWORK_LOGON,
                package,
                base.cast(),
                bytes as u32,
                ptr::null(),
                &source,
                &mut profile,
                &mut profile_len,
                &mut id,
                &mut token,
                &mut quotas,
                &mut detail,
            )
        });
        if !profile.is_null() {
            // SAFETY: the call allocated this block and we free it once.
            unsafe { LsaFreeReturnBuffer(profile) };
        }
        result?;
        // SAFETY: a successful call returned a new handle that we alone own.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };

        let mut primary = ptr::null_mut();
        // SAFETY: the token is open and the output is writable.
        check(unsafe {
            DuplicateTokenEx(
                token.as_raw_handle(),
                ACCESS,
                ptr::null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut primary,
            )
        })?;
        // SAFETY: as above.
        let token = Self(unsafe { OwnedHandle::from_raw_handle(primary) });
        if !token.account()?.eq_ignore_ascii_case(name) {
            return Err(invalid("logon returned a different account"));
        }
        Ok(token)
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0.as_raw_handle()
    }

    /// The account name as Windows spells it, without the machine.
    pub fn account(&self) -> io::Result<String> {
        identity::name(&User::of(&self.0)?)
    }

    /// A unique text form of the account's identifier.
    pub fn id(&self) -> io::Result<String> {
        Ok(User::of(&self.0)?.to_sddl())
    }

    /// An administrator logs on with full rights this way.
    pub fn elevated(&self) -> io::Result<bool> {
        identity::token_elevated(&self.0)
    }

    /// Load the account's home directory and settings. They are created for
    /// an account that never logged on.
    pub fn load_profile(&self) -> io::Result<Profile<'_>> {
        let mut name = wide(OsStr::new(&self.account()?))?;
        let mut info = PROFILEINFOW {
            dwSize: size_of::<PROFILEINFOW>() as u32,
            dwFlags: PI_NOUI,
            lpUserName: name.as_mut_ptr(),
            ..PROFILEINFOW::default()
        };
        // SAFETY: the token is open and the name outlives the call.
        check(unsafe { LoadUserProfileW(self.raw(), &mut info) })?;
        Ok(Profile(self, info.hProfile))
    }
}

/// Unloads on drop. End the account's processes first.
pub struct Profile<'a>(&'a Token, HANDLE);

impl Drop for Profile<'_> {
    fn drop(&mut self) {
        // SAFETY: we loaded this profile and unload it once.
        unsafe { UnloadUserProfile(self.0.raw(), self.1) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_current_token_names_this_account() -> io::Result<()> {
        let token = Token::current()?;
        assert_eq!(token.account()?, identity::account()?);
        assert!(token.id()?.starts_with("S-1-"));
        assert_eq!(token.elevated()?, identity::elevated()?);
        Ok(())
    }

    #[test]
    fn only_a_plain_local_name_reaches_the_logon() {
        for name in ["", r"domain\user", "user@example", "a\0b", ".:x"] {
            let error = Token::local(name).err().expect("accepted a bad name");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name:?}");
        }
        // Even a valid name needs the SYSTEM account.
        if !identity::elevated().unwrap() {
            assert!(Token::local(&identity::account().unwrap()).is_err());
        }
    }
}
