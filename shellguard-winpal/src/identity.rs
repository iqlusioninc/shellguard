//! Identify the account behind the current process token. Environment
//! variables such as USERNAME are only hints and are never consulted.

use crate::check;
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    Security::{
        EqualSid, GetLengthSid, GetTokenInformation, LookupAccountSidW, PSID, TOKEN_ELEVATION,
        TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

pub(crate) fn token(access: u32) -> io::Result<OwnedHandle> {
    let mut token = ptr::null_mut();
    // SAFETY: the pseudo-handle is always valid and `token` is writable.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) })?;
    // SAFETY: a successful call returned a new handle that we alone own.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// True for SYSTEM and for an administrator past the UAC prompt.
pub fn elevated() -> io::Result<bool> {
    token_elevated(&token(TOKEN_QUERY)?)
}

/// True only for the operating system's own account.
pub fn system() -> io::Result<bool> {
    Ok(User::current()?.to_sddl() == "S-1-5-18")
}

pub(crate) fn token_elevated(token: &OwnedHandle) -> io::Result<bool> {
    let (mut elevation, mut len) = (TOKEN_ELEVATION::default(), 0);
    // SAFETY: the output has the type and size that this class requires.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
    })?;
    Ok(elevation.TokenIsElevated != 0)
}

/// Token information containing one SID. Use u64 storage to give the
/// structure and the SID behind it sufficient alignment.
pub(crate) struct User(Vec<u64>);

impl User {
    pub(crate) fn current() -> io::Result<Self> {
        Self::of(&token(TOKEN_QUERY)?)
    }

    pub(crate) fn of(token: &OwnedHandle) -> io::Result<Self> {
        let mut len = 0;
        // SAFETY: a zero length asks only for the required size.
        let result = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                ptr::null_mut(),
                0,
                &mut len,
            )
        };
        let error = io::Error::last_os_error();
        if result != 0 || error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(error);
        }
        let mut data = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: `data` is writable for at least `len` bytes.
        check(unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                data.as_mut_ptr().cast(),
                len,
                &mut len,
            )
        })?;
        Ok(Self(data))
    }

    /// Valid only while `self` is borrowed.
    pub(crate) fn sid(&self) -> PSID {
        // SAFETY: the constructor stored a TOKEN_USER at this aligned address.
        // Its SID pointer refers to the same unmoved heap allocation.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// The SID in the string form that SDDL uses.
    pub(crate) fn to_sddl(&self) -> String {
        let sid = self.sid();
        // SAFETY: `sid` is a valid SID and GetLengthSid returns its full size.
        let bytes = unsafe {
            std::slice::from_raw_parts(sid.cast::<u8>().cast_const(), GetLengthSid(sid) as usize)
        };
        // Revision, count, a 48-bit big-endian authority, then u32 LE values.
        let mut authority = [0; 8];
        authority[2..].copy_from_slice(&bytes[2..8]);
        let mut text = format!("S-{}-{}", bytes[0], u64::from_be_bytes(authority));
        for part in bytes[8..].as_chunks().0 {
            let part = u32::from_le_bytes(*part);
            text.push_str(&format!("-{part}"));
        }
        text
    }

    /// # Safety
    /// `sid` must point to a valid SID.
    pub(crate) unsafe fn matches(&self, sid: PSID) -> bool {
        // SAFETY: both SIDs are valid, the second one by contract.
        unsafe { EqualSid(self.sid(), sid) != 0 }
    }
}

/// Return the account name without its domain.
pub fn account() -> io::Result<String> {
    name(&User::current()?)
}

pub(crate) fn name(user: &User) -> io::Result<String> {
    let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
    let (mut n, mut d, mut kind) = (name.len() as u32, domain.len() as u32, 0);
    // SAFETY: the SID is valid and each length describes its writable buffer.
    check(unsafe {
        LookupAccountSidW(
            ptr::null(),
            user.sid(),
            name.as_mut_ptr(),
            &mut n,
            domain.as_mut_ptr(),
            &mut d,
            &mut kind,
        )
    })?;
    String::from_utf16(&name[..n as usize]).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_names_a_user() -> io::Result<()> {
        assert!(!account()?.is_empty());
        assert!(User::current()?.to_sddl().starts_with("S-1-"));
        Ok(())
    }
}
