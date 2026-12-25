//! Check who owns an open file and who may change or read it.
//!
//! Always inspect the open handle. A second lookup by name could reach a
//! different object. Trust the current user, SYSTEM, Administrators and
//! TrustedInstaller. The last three can already replace any program the
//! user runs, much like root on Unix.

use crate::identity::User;
use std::{
    io,
    os::windows::io::{AsHandle, AsRawHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, Authorization::GetSecurityInfo,
        Authorization::SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, GetAce, INHERIT_ONLY_ACE,
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID, WinBuiltinAdministratorsSid,
        WinCreatorOwnerRightsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
    },
    System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
};

/// What an account outside the trusted set may do with an object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rule {
    /// Nothing at all. For private keys.
    Private,
    /// Read only. For public pins and the directory holding them.
    ReadOnly,
    /// Read, and add new entries. `C:\` commonly lets every user create a
    /// directory. That cannot rename, delete or replace an existing entry.
    Ancestor,
}

impl Rule {
    fn forbidden(self) -> u32 {
        let replace = DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
        match self {
            Self::Private => u32::MAX,
            Self::Ancestor => replace,
            Self::ReadOnly => {
                replace
                    | GENERIC_WRITE
                    | FILE_WRITE_DATA
                    | FILE_APPEND_DATA
                    | FILE_WRITE_EA
                    | FILE_WRITE_ATTRIBUTES
            }
        }
    }
}

// NT SERVICE\TrustedInstaller, the usual owner of `C:\`. It has no
// WELL_KNOWN_SID_TYPE. The values are a hash of the fixed service name.
const TRUSTED_INSTALLER: [u32; 6] = [
    80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464,
];

/// # Safety
/// `sid` must point to a valid SID.
unsafe fn trusted(user: &User, sid: PSID) -> bool {
    // SAFETY: valid by contract. A SID is a revision byte, a count byte, six
    // authority bytes and then `count` 32-bit values, aligned for u32.
    unsafe {
        let bytes = sid.cast::<u8>().cast_const();
        let installer = *bytes.add(1) == 6
            && std::slice::from_raw_parts(bytes.add(2), 6) == [0, 0, 0, 0, 0, 5]
            && (0..6).all(|i| {
                bytes.add(8 + 4 * i).cast::<u32>().read_unaligned() == TRUSTED_INSTALLER[i]
            });
        installer
            || user.matches(sid)
            || IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
    }
}

struct Descriptor(*mut std::ffi::c_void);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocated this block and we free it once.
        unsafe { LocalFree(self.0) };
    }
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// Require a trusted owner and an explicit access list that satisfies
/// `rule`. The handle needs READ_CONTROL access. Fail closed on a missing
/// list and on conditional or object entries that we do not interpret.
pub fn check(file: impl AsHandle, rule: Rule) -> io::Result<()> {
    let user = User::current()?;
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: the handle is borrowed for the call. The output pointers refer
    // into `descriptor`, which we keep until the end of this function.
    let status = unsafe {
        GetSecurityInfo(
            file.as_handle().as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = Descriptor(descriptor);
    // SAFETY: a non-null owner points to a valid SID in the descriptor.
    if owner.is_null() || !unsafe { trusted(&user, owner) } {
        return Err(denied("untrusted file owner"));
    }
    if dacl.is_null() {
        return Err(denied("file has no access list"));
    }

    // SAFETY: the system returned a valid ACL.
    let count = unsafe { (*dacl).AceCount };
    for index in 0..count.into() {
        let mut entry = ptr::null_mut();
        // SAFETY: the ACL is valid and `index` is below its count.
        crate::check(unsafe { GetAce(dacl, index, &mut entry) })?;
        // SAFETY: every entry starts with this header.
        let header = unsafe { *entry.cast::<ACE_HEADER>() };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0
            || u32::from(header.AceType) == ACCESS_DENIED_ACE_TYPE
        {
            // One only affects future children, the other only removes access.
            continue;
        }
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
            return Err(denied("unsupported file access entry"));
        }
        let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
        // SAFETY: the type tag selects this layout. The SID starts at SidStart.
        let (mask, sid) = unsafe { ((*entry).Mask, (&raw mut (*entry).SidStart).cast()) };
        // SAFETY: the SID is part of the valid entry. OWNER RIGHTS only
        // applies to the owner, checked above.
        let allowed =
            unsafe { trusted(&user, sid) || IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != 0 };
        if !allowed && mask & rule.forbidden() != 0 {
            return Err(denied("file is accessible to other accounts"));
        }
    }
    Ok(())
}
