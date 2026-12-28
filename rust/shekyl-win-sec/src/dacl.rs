// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Who a file's or directory's security descriptor lets write or read it,
//! for the daemon configuration's allowlist (`DAEMON_CONFIG_CUTOVER.md`
//! §2.4): write is permitted only to SYSTEM, Administrators, TrustedInstaller and the
//! daemon's own account, and any other access-control entry that grants
//! it refuses, whatever it names. [`keystore_directory`](crate::dacl::keystore_directory) is the staking
//! service's store: listing and adding a file are refused too, and a
//! conditional entry is refused rather than judged from the part this
//! walk can see.
//!
//! The walk reads the DACL's allow entries that apply to the object itself
//! (inherit-only entries bind children, not it) and the owner, who can
//! always rewrite the DACL. Deny entries are not subtracted: an allow for a
//! principal outside the list is a refusal even when a deny also names it,
//! because the check is an allowlist of principals, not a computation of
//! effective rights.

#![cfg(windows)]

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    LocalFree, ERROR_INVALID_ACL, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE,
};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
    ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES,
    FILE_WRITE_DATA, FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};

/// Whether an entry that applies to the object itself is one this walk
/// does not evaluate. Inherit-only entries bind children, not the object.
/// A plain allow or deny is evaluated. Anything else — a conditional
/// allow, an object allow — can grant access the masks above never see.
fn opaque_entry(ace_type: u32, flags: u32) -> bool {
    if flags & INHERIT_ONLY_ACE != 0 {
        return false;
    }
    !matches!(ace_type, ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE)
}

use crate::sid::{current_user_sid, sid_to_string, SidString};

/// SYSTEM.
pub(crate) const SYSTEM: &str = "S-1-5-18";
/// BUILTIN\Administrators.
pub(crate) const ADMINISTRATORS: &str = "S-1-5-32-544";
/// NT SERVICE\TrustedInstaller, the Windows servicing account that owns
/// the system tree: a default `C:\` grants it full control, and nothing
/// below it is the operator's to restrict. Its SID is fixed.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// One principal the descriptor grants the right to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grantee {
    /// SYSTEM, Administrators, or the calling account.
    Permitted,
    /// Anyone else, by SID.
    Other(String),
}

/// Why the descriptor could not be read.
#[derive(Debug)]
pub struct DaclError(u32);

impl std::fmt::Display for DaclError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the security descriptor could not be read (os error {})",
            self.0
        )
    }
}

impl std::error::Error for DaclError {}

impl DaclError {
    /// The OS error the read failed with.
    #[must_use]
    pub fn code(&self) -> u32 {
        self.0
    }
}

/// Any write right, on a file or a directory.
const WRITE_MASK: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

/// The rights on a directory that let a principal replace or remove an
/// entry below it, or the directory itself: delete a child, delete or
/// rename the directory, or take its descriptor. Every directory this rule
/// judges is one a path the daemon opened passes through, so the entry
/// below it exists, and adding an entry cannot take its name. So neither
/// `FILE_WRITE_DATA` ("add a file") nor `FILE_APPEND_DATA` ("add a
/// subdirectory") is here: a stock `C:\ProgramData` grants BUILTIN\Users
/// both, and a stock `C:\` the second, and neither changes a file the
/// daemon reads. Nor are the attribute and EA writes, which touch the
/// directory's own metadata, or `GENERIC_WRITE`, which on a directory maps
/// to those same adds and writes. `DELETE` is: a principal that can rename a
/// directory away can make another in its place.
const DIRECTORY_WRITE_MASK: u32 =
    FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

/// Any read right.
const READ_MASK: u32 = FILE_READ_DATA | GENERIC_READ | GENERIC_ALL;

/// Who may write `path`: the owner, and every allow entry carrying a write
/// right.
///
/// # Errors
/// [`DaclError`] when the descriptor cannot be read.
pub fn write_grantees(path: &Path) -> Result<Vec<Grantee>, DaclError> {
    grantees(path, WRITE_MASK, true)
}

/// Who may replace or remove an entry of the directory `path`, or the
/// directory itself: the owner, and every allow entry that can delete a
/// child, delete or rename the directory, or take the descriptor. The rule
/// for a directory above a file the daemon reads.
///
/// # Errors
/// [`DaclError`] when the descriptor cannot be read.
pub fn directory_write_grantees(path: &Path) -> Result<Vec<Grantee>, DaclError> {
    grantees(path, DIRECTORY_WRITE_MASK, true)
}

/// Who may read `path`: the owner, who can always rewrite the access list
/// and so read, and every allow entry carrying a read right. The rule a
/// file holding a secret is read by, which has no write check before it.
///
/// # Errors
/// [`DaclError`] when the descriptor cannot be read.
pub fn read_grantees(path: &Path) -> Result<Vec<Grantee>, DaclError> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    Ok(read_grantees_in(&read_descriptor(&wide, SE_FILE_OBJECT)?))
}

/// [`read_grantees`] of a descriptor in hand: the owner first.
fn read_grantees_in(view: &DescriptorView) -> Vec<Grantee> {
    grantees_in(view, READ_MASK, true)
}

/// Whether a SID is one of the platform's own principals: SYSTEM,
/// Administrators or TrustedInstaller.
#[must_use]
pub fn is_platform_principal(sid: &SidString) -> bool {
    matches!(sid.as_str(), SYSTEM | ADMINISTRATORS | TRUSTED_INSTALLER)
}

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `GetNamedSecurityInfoW` allocates the descriptor with
        // `LocalAlloc`; it is freed exactly once, here.
        unsafe { LocalFree(self.0.cast::<c_void>()) };
    }
}

fn grantees(path: &Path, mask: u32, include_owner: bool) -> Result<Vec<Grantee>, DaclError> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    Ok(grantees_in(
        &read_descriptor(&wide, SE_FILE_OBJECT)?,
        mask,
        include_owner,
    ))
}

/// Who may read and who may write, from an owner and a DACL already in
/// hand. The same classification as [`read_grantees`] and [`write_grantees`],
/// with no second query: a caller that already holds the descriptor judges
/// that snapshot.
///
/// # Safety
///
/// `owner` is null or a valid SID, and `dacl` is null or a valid ACL, both
/// alive for this call.
///
/// # Errors
/// [`DaclError`] when the access list cannot be walked.
#[allow(unsafe_code)]
pub(crate) unsafe fn grantees_of(
    owner: *mut c_void,
    dacl: *mut ACL,
) -> Result<(Vec<Grantee>, Vec<Grantee>), DaclError> {
    // SAFETY: the caller upholds `view_of`'s contract for this call.
    let view = unsafe { view_of(owner, dacl) }?;
    Ok((
        grantees_in(&view, READ_MASK, false),
        grantees_in(&view, WRITE_MASK, true),
    ))
}

/// Why a staking-service keystore directory is not one only this account,
/// SYSTEM and Administrators can list or write.
#[derive(Debug)]
pub enum KeystoreDirectoryFault {
    /// The descriptor could not be read.
    Unreadable(DaclError),
    /// `principal` can list the names in it.
    Listed {
        /// The principal.
        principal: String,
    },
    /// `principal` can add, remove or replace a file in it.
    Written {
        /// The principal.
        principal: String,
    },
    /// A conditional or object entry applies to the directory. The plain
    /// allow entries are then not the whole grant.
    Conditional,
}

impl std::fmt::Display for KeystoreDirectoryFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.clause())
    }
}

impl std::error::Error for KeystoreDirectoryFault {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreadable(error) => Some(error),
            _ => None,
        }
    }
}

impl KeystoreDirectoryFault {
    /// The operator's clause, for a diagnostic that already names the
    /// directory.
    #[must_use]
    pub fn clause(&self) -> String {
        match self {
            Self::Unreadable(error) => error.to_string(),
            Self::Listed { principal } => format!("{principal} can list it"),
            Self::Written { principal } => {
                format!("{principal} can add, remove or replace a file in it")
            }
            Self::Conditional => "a conditional access entry applies, so who can list it or \
                                  add a file cannot be judged"
                .to_owned(),
        }
    }
}

/// Whether `path` is a directory only this account, SYSTEM and
/// Administrators can list or write, adding a file included.
///
/// A conditional or object entry is refused: this walk does not evaluate
/// it, so the plain entries are not the whole grant. `MAXIMUM_ALLOWED` in
/// an allow mask is not such an entry. It is a requested-access bit, not a
/// right, and an entry whose mask is only that bit grants neither listing
/// nor adding a file.
///
/// # Errors
///
/// [`KeystoreDirectoryFault`].
pub fn keystore_directory(path: &Path) -> Result<(), KeystoreDirectoryFault> {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let view =
        read_descriptor(&wide, SE_FILE_OBJECT).map_err(KeystoreDirectoryFault::Unreadable)?;
    judge_keystore(&view)
}

/// [`keystore_directory`] of a descriptor already in hand.
fn judge_keystore(view: &DescriptorView) -> Result<(), KeystoreDirectoryFault> {
    if view.opaque {
        return Err(KeystoreDirectoryFault::Conditional);
    }
    if let Some(principal) = other_principal(&grantees_in(view, READ_MASK, true)) {
        return Err(KeystoreDirectoryFault::Listed { principal });
    }
    if let Some(principal) = other_principal(&grantees_in(view, WRITE_MASK, true)) {
        return Err(KeystoreDirectoryFault::Written { principal });
    }
    Ok(())
}

/// The first principal the walk does not permit.
fn other_principal(grantees: &[Grantee]) -> Option<String> {
    grantees.iter().find_map(|grantee| match grantee {
        Grantee::Permitted => None,
        Grantee::Other(sid) => Some(sid.clone()),
    })
}

/// The grantees in `view` holding a right in `mask`, the owner first when
/// `include_owner`. This account and the platform's principals are
/// [`Grantee::Permitted`].
fn grantees_in(view: &DescriptorView, mask: u32, include_owner: bool) -> Vec<Grantee> {
    let me = current_user_sid().ok();
    let classify = |s: &SidString| -> Grantee {
        let permitted = is_platform_principal(s) || me.as_ref() == Some(s);
        if permitted {
            Grantee::Permitted
        } else {
            Grantee::Other(s.as_str().to_owned())
        }
    };
    let mut out = Vec::new();
    if include_owner {
        out.extend(view.owner.as_ref().map(classify));
    }
    match &view.allowed {
        None => out.push(Grantee::Other(
            "Everyone (no access-control list)".to_owned(),
        )),
        Some(allowed) => out.extend(
            allowed
                .iter()
                .filter(|(_, ace_mask)| ace_mask & mask != 0)
                .map(|(sid, _)| classify(sid)),
        ),
    }
    out
}

/// An object's owner and its allow and deny entries that apply to the
/// object itself (inherit-only entries are skipped): each SID with its
/// access mask. `allowed` is `None` for a null DACL, which grants everyone
/// everything (and holds no deny entry).
pub(crate) struct DescriptorView {
    pub(crate) owner: Option<SidString>,
    pub(crate) allowed: Option<Vec<(SidString, u32)>>,
    pub(crate) denied: Vec<(SidString, u32)>,
    /// An entry that applies to the object and is not a plain allow or
    /// deny: a conditional or object entry, whose grant this walk does
    /// not evaluate. An install refuses the path rather than trusting it.
    pub(crate) opaque: bool,
}

/// Read the owner and the DACL of the object `name` (NUL-terminated wide
/// string) of type `object`.
#[allow(unsafe_code)]
pub(crate) fn read_descriptor(
    name: &[u16],
    object: windows_sys::Win32::Security::Authorization::SE_OBJECT_TYPE,
) -> Result<DescriptorView, DaclError> {
    let mut owner: *mut c_void = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `name` is NUL-terminated and outlives the call; every
    // out-parameter is a local; `owner` and `dacl` point into the descriptor
    // `psd`, which the guard frees after they are consumed.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            object,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            &raw mut dacl,
            std::ptr::null_mut(),
            &raw mut psd,
        )
    };
    if rc != 0 {
        return Err(DaclError(rc));
    }
    let _guard = Descriptor(psd);
    // SAFETY: `owner` and `dacl` point into `psd`, which `_guard` keeps alive
    // until this returns.
    unsafe { view_of(owner, dacl) }
}

/// The owner and the entries of a DACL that apply to the object itself.
///
/// # Safety
/// `owner` is null or a valid SID, and `dacl` is null or a valid ACL, both
/// inside a descriptor that outlives this call.
#[allow(unsafe_code)]
unsafe fn view_of(owner: *mut c_void, dacl: *mut ACL) -> Result<DescriptorView, DaclError> {
    let owner = if owner.is_null() {
        None
    } else {
        sid_to_string(owner).ok()
    };
    if dacl.is_null() {
        return Ok(DescriptorView {
            owner,
            allowed: None,
            denied: Vec::new(),
            opaque: false,
        });
    }
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is a live ACL inside `psd`; `info` is a local of the
    // size passed.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&raw mut info).cast::<c_void>(),
            u32::try_from(std::mem::size_of::<ACL_SIZE_INFORMATION>()).expect("fits"),
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(DaclError(crate::sid::last_error()));
    }
    let mut allowed = Vec::new();
    let mut denied = Vec::new();
    let mut opaque = false;
    for index in 0..info.AceCount {
        let mut ace: *mut c_void = std::ptr::null_mut();
        // SAFETY: `index` is below the ACE count the ACL reported. `GetAce`
        // writes `ace` on success; the null check below refuses a success
        // that did not, so every later read is of a live ACE.
        if unsafe { GetAce(dacl, index, &raw mut ace) } == 0 {
            return Err(DaclError(crate::sid::last_error()));
        }
        // `GetAce` writes `ace` when it returns success. A pointer analysis
        // does not model that write, and a null ACE is not readable.
        if ace.is_null() {
            return Err(DaclError(ERROR_INVALID_ACL));
        }
        // SAFETY: every ACE begins with an `ACE_HEADER`.
        let header = unsafe { ace.cast::<ACE_HEADER>().read_unaligned() };
        let ace_type = u32::from(header.AceType);
        let flags = u32::from(header.AceFlags);
        if opaque_entry(ace_type, flags) {
            opaque = true;
            continue;
        }
        let into = match ace_type {
            ACCESS_ALLOWED_ACE_TYPE => &mut allowed,
            ACCESS_DENIED_ACE_TYPE => &mut denied,
            _ => continue,
        };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        // The type says this ACE is an `ACCESS_ALLOWED_ACE` or an
        // `ACCESS_DENIED_ACE`, which share one layout: a header, a mask, and
        // `SidStart`, the first dword of the SID that follows in the ACL.
        let entry = ace.cast::<ACCESS_ALLOWED_ACE>();
        // SAFETY: `entry` points at an ACE of that layout inside the ACL, so
        // its mask is in bounds. Read unaligned, as the header is: an ACE is
        // dword-aligned by contract, and the read does not depend on it.
        let ace_mask = unsafe { std::ptr::addr_of!((*entry).Mask).read_unaligned() };
        // SAFETY: as above; this takes `SidStart`'s address and reads nothing.
        let sid = unsafe { (&raw const (*entry).SidStart).cast_mut().cast::<c_void>() };
        if let Ok(sid) = sid_to_string(sid) {
            into.push((sid, ace_mask));
        }
    }
    Ok(DescriptorView {
        owner,
        allowed: Some(allowed),
        denied,
        opaque,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_CALLBACK_ACE_TYPE;

    /// A conditional or object entry that applies to the object is not a
    /// grant this walk can see, so an install must refuse the path. An
    /// inherit-only entry binds a child, not the object. Red edit: treat
    /// a callback allow as a plain allow, and a path only a condition
    /// makes writable passes the install.
    #[test]
    fn a_conditional_entry_on_the_object_is_not_evaluated() {
        assert!(opaque_entry(ACCESS_ALLOWED_CALLBACK_ACE_TYPE, 0));
        assert!(!opaque_entry(
            ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
            INHERIT_ONLY_ACE
        ));
        assert!(!opaque_entry(ACCESS_ALLOWED_ACE_TYPE, 0));
        assert!(!opaque_entry(ACCESS_DENIED_ACE_TYPE, 0));
    }

    /// `sddl`'s owner and the entries that apply to the object, as
    /// [`read_descriptor`] reads them from a file.
    #[allow(unsafe_code)]
    fn view_of_sddl(sddl: &str) -> DescriptorView {
        use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, GetSecurityDescriptorOwner};
        let descriptor = crate::sddl::OwnerOnlyDescriptor::from_sddl(sddl).expect("parses");
        let mut owner: *mut c_void = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = 0;
        let mut present = 0;
        // SAFETY: the descriptor is live for both calls and every
        // out-parameter is a local; `owner` and `dacl` point into it.
        let read = unsafe {
            GetSecurityDescriptorOwner(
                descriptor.descriptor_ptr(),
                &raw mut owner,
                &raw mut defaulted,
            ) != 0
                && GetSecurityDescriptorDacl(
                    descriptor.descriptor_ptr(),
                    &raw mut present,
                    &raw mut dacl,
                    &raw mut defaulted,
                ) != 0
        };
        assert!(read && present != 0, "{sddl} has an owner and a DACL");
        // SAFETY: `owner` and `dacl` point into `descriptor`, alive here.
        unsafe { view_of(owner, dacl) }.expect("the DACL reads")
    }

    /// **A directory above a file the daemon reads is judged by who can
    /// replace an entry below it, or the directory itself.** The stock
    /// descriptors a Windows service's folders sit below pass: a stock
    /// `C:\ProgramData` lets Users add files and folders and a stock `C:\`
    /// lets Authenticated Users add folders, and neither takes the name of
    /// an entry that exists. Deleting a child, deleting or renaming the
    /// directory, taking its descriptor and owning it are each refused. Red
    /// edits: `FILE_WRITE_DATA` back in the mask, and `C:\ProgramData` names
    /// Users, so a configured service never starts on a stock install (found
    /// on a Windows host); `DELETE` out, and a directory Users can rename
    /// away passes.
    #[test]
    fn a_directory_is_judged_by_who_can_replace_an_entry() {
        const USERS: &str = "S-1-5-32-545";
        const PROGRAM_DATA: &str = "O:SYG:SYD:PAI(A;OICIIO;GA;;;CO)(A;OICI;FA;;;SY)\
                                    (A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;CI;DCLCRPCR;;;BU)";
        const DRIVE_ROOT: &str = "O:SYG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)\
                                  (A;OICI;0x1200a9;;;BU)(A;OICIIO;SDGXGWGR;;;AU)(A;;LC;;;AU)";
        let others = |sddl: &str| -> Vec<String> {
            grantees_in(&view_of_sddl(sddl), DIRECTORY_WRITE_MASK, true)
                .into_iter()
                .filter_map(|g| match g {
                    Grantee::Permitted => None,
                    Grantee::Other(sid) => Some(sid),
                })
                .collect()
        };
        assert!(
            others(PROGRAM_DATA).is_empty(),
            "{:?}",
            others(PROGRAM_DATA)
        );
        assert!(others(DRIVE_ROOT).is_empty(), "{:?}", others(DRIVE_ROOT));
        // Delete a child, delete the directory, take its descriptor, own it.
        for (grant, what) in [
            ("(A;;DT;;;BU)", "delete a child"),
            ("(A;;SD;;;BU)", "delete or rename the directory"),
            ("(A;;WD;;;BU)", "rewrite its access list"),
            ("(A;;WO;;;BU)", "take it"),
            ("(A;;FA;;;BU)", "full control"),
        ] {
            let sddl = format!("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA){grant}");
            assert_eq!(others(&sddl), vec![USERS.to_owned()], "a grant to {what}");
        }
        assert_eq!(
            others("O:BUG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"),
            vec![USERS.to_owned()],
            "an owner"
        );
    }

    /// **The owner of a secret file is one of its readers**: it can always
    /// rewrite the access list. A file another account owns, whose list
    /// grants only this account, names that owner; the same file owned by
    /// this account or SYSTEM names no one. Red edit: build
    /// [`read_grantees_in`] without the owner, and the foreign-owned file
    /// is read.
    #[test]
    fn a_secret_files_owner_is_one_of_its_readers() {
        let me = current_user_sid().expect("this account's SID");
        let other = SidString::from_raw("S-1-5-21-1-2-3-4242".to_owned());
        let owned_by = |owner: SidString| DescriptorView {
            owner: Some(owner),
            allowed: Some(vec![(me.clone(), FILE_READ_DATA)]),
            denied: Vec::new(),
            opaque: false,
        };
        let others = |view: &DescriptorView| -> Vec<String> {
            read_grantees_in(view)
                .into_iter()
                .filter_map(|g| match g {
                    Grantee::Permitted => None,
                    Grantee::Other(sid) => Some(sid),
                })
                .collect()
        };
        assert_eq!(
            others(&owned_by(other.clone())),
            vec![other.as_str().to_owned()]
        );
        assert!(others(&owned_by(me.clone())).is_empty());
        assert!(others(&owned_by(SidString::from_raw(SYSTEM.to_owned()))).is_empty());
    }

    /// A keystore directory is this account's alone when the only principals
    /// are the platform's, and is refused by what another principal can do.
    /// A conditional entry is refused even with no plain grant beside it:
    /// the walk cannot see what it allows. `MAXIMUM_ALLOWED` is a requested
    /// access, not a grant of listing or adding, so an entry that carries
    /// only that bit does not admit the principal. Red edit: treat that bit
    /// as full control, and a directory nobody can list is refused; ignore
    /// `opaque`, and a callback allow passes.
    #[test]
    fn a_keystore_directory_is_refused_by_the_grant_it_can_see() {
        use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;
        let users = SidString::from_raw("S-1-5-32-545".to_owned());
        let allowing = |mask: u32, opaque: bool| DescriptorView {
            owner: Some(SidString::from_raw(SYSTEM.to_owned())),
            allowed: Some(vec![(users.clone(), mask)]),
            denied: Vec::new(),
            opaque,
        };
        assert!(judge_keystore(&allowing(0, false)).is_ok());
        assert!(
            judge_keystore(&allowing(MAXIMUM_ALLOWED, false)).is_ok(),
            "MAXIMUM_ALLOWED grants neither listing nor adding"
        );
        assert!(matches!(
            judge_keystore(&allowing(FILE_READ_DATA | MAXIMUM_ALLOWED, false)),
            Err(KeystoreDirectoryFault::Listed { principal }) if principal == users.as_str()
        ));
        assert!(matches!(
            judge_keystore(&allowing(FILE_WRITE_DATA, false)),
            Err(KeystoreDirectoryFault::Written { principal }) if principal == users.as_str()
        ));
        assert!(matches!(
            judge_keystore(&allowing(0, true)),
            Err(KeystoreDirectoryFault::Conditional)
        ));
    }
}
