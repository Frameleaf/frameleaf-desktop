//! Private mutable state belongs to the process user, never an environment-selected account.
use std::{
    fs::{self, File, OpenOptions},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::{GetLastError, LocalFree, ERROR_NO_TOKEN},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SDDL_REVISION_1,
        },
        GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        CreateDirectoryW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_NO_RECALL,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, READ_CONTROL,
    },
    System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken},
};
const ERROR: &str = "runtime_store_directory_not_private";
struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
/// Refuse thread impersonation rather than creating state for an ambiguous effective identity.
fn current_user() -> Result<Vec<u8>, String> {
    let mut raw = std::ptr::null_mut();
    if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut raw) } != 0 {
        let _token = unsafe { OwnedHandle::from_raw_handle(raw) };
        return Err(ERROR.into());
    }
    if unsafe { GetLastError() } != ERROR_NO_TOKEN {
        return Err(ERROR.into());
    }
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 || raw.is_null()
    {
        return Err(ERROR.into());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut buffer = [0usize; 128];
    let mut size = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(&buffer) as u32,
            &mut size,
        )
    } == 0
        || size as usize > std::mem::size_of_val(&buffer)
        || (size as usize) < std::mem::size_of::<TOKEN_USER>()
    {
        return Err(ERROR.into());
    }
    let sid = unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    let start = buffer.as_ptr() as usize;
    let offset = (sid as usize).checked_sub(start).ok_or(ERROR)?;
    if offset.checked_add(8).is_none_or(|end| end > size as usize) {
        return Err(ERROR.into());
    }
    let sid_size = 8 + 4 * usize::from(unsafe { *sid.cast::<u8>().add(1) });
    if offset
        .checked_add(sid_size)
        .is_none_or(|end| end > size as usize)
    {
        return Err(ERROR.into());
    }
    unsafe { super::native::sid_bytes(sid) }.map_err(|_| ERROR.into())
}
fn sid_name(user: &[u8]) -> Result<String, String> {
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.as_ptr().cast_mut().cast(), &mut text) } == 0
        || text.is_null()
    {
        return Err(ERROR.into());
    }
    let _text = Local(text.cast());
    let length = (0..256)
        .find(|i| unsafe { *text.add(*i) == 0 })
        .ok_or(ERROR)?;
    String::from_utf16(unsafe { std::slice::from_raw_parts(text, length) })
        .map_err(|_| ERROR.into())
}
pub(crate) fn process_user_sid() -> Result<String, String> {
    sid_name(&current_user()?)
}
/// Pin ownership to the process SID and stop parent ACL changes from adding foreign grants.
fn descriptor(user: &[u8]) -> Result<Local, String> {
    let sid = sid_name(user)?;
    let sddl: Vec<u16> = format!("O:{sid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})\0")
        .encode_utf16()
        .collect();
    let mut value = Local(std::ptr::null_mut());
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut value.0,
            std::ptr::null_mut(),
        )
    } == 0
        || value.0.is_null()
    {
        return Err(ERROR.into());
    }
    Ok(value)
}
/// Only directories need data/list access for effective pins; files need metadata/security access.
fn open(path: &Path) -> Result<File, String> {
    let metadata_access = READ_CONTROL | FILE_READ_ATTRIBUTES;
    let acquire = |access| {
        OpenOptions::new()
            .access_mode(access)
            .share_mode(3)
            .custom_flags(
                FILE_FLAG_BACKUP_SEMANTICS
                    | FILE_FLAG_OPEN_REPARSE_POINT
                    | FILE_FLAG_OPEN_NO_RECALL,
            )
            .open(path)
            .map_err(|_| ERROR)
    };
    let mut file = acquire(metadata_access)?;
    let info = file.metadata().map_err(|_| ERROR)?;
    if (!info.is_dir() && !info.is_file()) || info.file_attributes() & 0x400 != 0 {
        return Err(ERROR.into());
    }
    if info.is_dir() {
        file = acquire(metadata_access | FILE_LIST_DIRECTORY)?;
        let info = file.metadata().map_err(|_| ERROR)?;
        if !info.is_dir() || info.file_attributes() & 0x400 != 0 {
            return Err(ERROR.into());
        }
    }
    Ok(file)
}
/// Create or open a data directory and hold it and its ancestors open while the caller works.
/// Owners and ACLs are never inspected: a folder's permissions do not stop Frameleaf using it.
fn directory(path: &Path, user: &[u8], mode: DirectoryMode) -> Result<Vec<File>, String> {
    if !super::sid_valid(user) {
        return Err(ERROR.into());
    }
    // Follow links first: a data folder reached through a junction or symlink, itself or
    // through its parent, is still the data folder. A path that does not resolve is used as given.
    let followed = fs::canonicalize(path).ok().or_else(|| {
        Some(
            fs::canonicalize(path.parent()?)
                .ok()?
                .join(path.file_name()?),
        )
    });
    let path = followed.as_deref().unwrap_or(path);
    crate::native_runtime::absolute_directory(path.parent().ok_or(ERROR)?)?;
    let physical = super::stable_path(path.parent().ok_or(ERROR)?)?;
    // Native directory APIs need the extended spelling; process launches keep their captured spelling.
    let parent = PathBuf::from(format!(
        r"\\?\GLOBALROOT{}",
        physical
            .to_str()
            .ok_or(ERROR)?
            .strip_prefix(r"\\.\GLOBALROOT")
            .ok_or(ERROR)?
    ));
    let text = parent.to_str().ok_or(ERROR)?;
    // Hold the physical parent chain against deletion until the caller is finished.
    let mut parents = Vec::new();
    for part in super::filesystem_components(text).ok_or(ERROR)? {
        parents.push(open(Path::new(part))?);
    }
    let path: PathBuf = parent.join(path.file_name().ok_or(ERROR)?);
    super::filesystem_components(path.to_str().ok_or(ERROR)?).ok_or(ERROR)?;
    match fs::symlink_metadata(&path) {
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && !matches!(mode, DirectoryMode::ExistingOnly) =>
        {
            let security = descriptor(user)?;
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: security.0,
                bInheritHandle: 0,
            };
            let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            if name.len() > 32767
                || name[..name.len() - 1].contains(&0)
                || unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0
            {
                #[cfg(test)]
                eprintln!("private directory creation at {path:?}: os={}", unsafe {
                    GetLastError()
                });
                return Err(ERROR.into());
            }
            if matches!(mode, DirectoryMode::CreateNew) {
                return Ok(parents);
            }
        }
        Ok(_) if matches!(mode, DirectoryMode::CreateNew) => {
            return Err("runtime_store_directory_exists".into())
        }
        Ok(_) => {}
        Err(_) => return Err(ERROR.into()),
    }
    let file = open(&path)?;
    if !file.metadata().map_err(|_| ERROR)?.is_dir() {
        return Err(ERROR.into());
    }
    parents.push(file);
    Ok(parents)
}

/// Create the directory if it is missing; an existing one is used as it is.
pub(crate) fn private_directory(path: &Path) -> Result<(), String> {
    let result = directory(path, &current_user()?, DirectoryMode::CreateOrReuse).map(|_| ());
    #[cfg(test)]
    if let Err(error) = &result {
        eprintln!("private directory admission at {path:?}: {error}");
    }
    result
}

/// Create a new directory; an existing one is refused, never adopted.
pub(crate) fn create_private_directory(path: &Path) -> Result<(), String> {
    directory(path, &current_user()?, DirectoryMode::CreateNew).map(|_| ())
}

pub(crate) fn require_private_directory(path: &Path) -> Result<(), String> {
    let user = current_user()?;
    directory(path, &user, DirectoryMode::ExistingOnly).map(|_| ())
}
pub(crate) fn pin_private_directory(path: &Path) -> Result<Vec<File>, String> {
    let user = current_user()?;
    directory(path, &user, DirectoryMode::ExistingOnly)
}
/// Kept for its callers: nothing is inspected, so a library pins like any directory.
pub(crate) fn pin_private_library_directory(path: &Path) -> Result<Vec<File>, String> {
    pin_private_directory(path)
}
/// `private_directory`, keeping the directory and its ancestors pinned.
pub(crate) fn private_directory_pinned(path: &Path) -> Result<Vec<File>, String> {
    directory(path, &current_user()?, DirectoryMode::CreateOrReuse)
}
/// Kept for its callers: pins an existing directory, like `pin_private_directory`.
pub(crate) fn pin_private_child(path: &Path) -> Result<Vec<File>, String> {
    pin_private_directory(path)
}
enum DirectoryMode {
    CreateOrReuse,
    CreateNew,
    ExistingOnly,
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce,
        Authorization::{SetSecurityInfo, SE_FILE_OBJECT},
        InitializeAcl, ACL, ACL_REVISION, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_ALL_ACCESS, FILE_GENERIC_READ, WRITE_DAC};
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    /// Add a read grant for the built-in Users group, as a careless `icacls` would.
    fn grant_users_read(path: &Path) {
        let file = OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .share_mode(3)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap();
        let user = current_user().unwrap();
        let users = [1u8, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0];
        let mut storage = [0u32; 128];
        let acl = storage.as_mut_ptr().cast::<ACL>();
        unsafe {
            assert_ne!(
                InitializeAcl(acl, std::mem::size_of_val(&storage) as u32, ACL_REVISION),
                0
            );
            assert_ne!(
                AddAccessAllowedAce(
                    acl,
                    ACL_REVISION,
                    FILE_ALL_ACCESS,
                    user.as_ptr().cast_mut().cast()
                ),
                0
            );
            assert_ne!(
                AddAccessAllowedAce(
                    acl,
                    ACL_REVISION,
                    FILE_GENERIC_READ,
                    users.as_ptr().cast_mut().cast()
                ),
                0
            );
            assert_eq!(
                SetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    acl,
                    std::ptr::null()
                ),
                0
            );
        }
    }
    /// A private profile root with an empty private `state` inside it.
    fn profile(name: &str) -> (Fixture, PathBuf) {
        let root = Fixture(
            std::env::temp_dir().join(format!("frameleaf-{name}-{}", uuid::Uuid::new_v4())),
        );
        private_directory(&root.0).unwrap();
        let state = root.0.join("state");
        private_directory(&state).unwrap();
        (root, state)
    }

    #[test]
    fn a_folder_other_accounts_can_read_is_still_used() {
        // Users were locked out of AI processing when anything in a data folder carried a
        // grant for another account. Permissions are not Frameleaf's to police.
        for place in ["", "secrets", "database/base/1", "media/2026/photo.jpg"] {
            let (root, state) = profile("foreign-grant");
            let target = place
                .split('/')
                .filter(|part| !part.is_empty())
                .fold(state.clone(), |path, part| path.join(part));
            if target.extension().is_some() {
                fs::create_dir_all(target.parent().unwrap()).unwrap();
                fs::write(&target, b"synthetic").unwrap();
            } else {
                fs::create_dir_all(&target).unwrap();
            }
            grant_users_read(&target);
            private_directory(&state).unwrap();
            private_directory(&root.0).unwrap();
            require_private_directory(&state).unwrap();
            // A directory made outside Frameleaf, inheriting its ACL, is used too.
            let inherited = root.0.join("inherited");
            fs::create_dir(&inherited).unwrap();
            private_directory(&inherited).unwrap();
            drop(pin_private_library_directory(&state).unwrap());
        }
    }

    #[test]
    fn a_folder_reached_through_a_junction_is_still_used() {
        let (root, _state) = profile("junction-target");
        let link = Fixture(
            std::env::temp_dir().join(format!("frameleaf-junction-{}", uuid::Uuid::new_v4())),
        );
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link.0)
            .arg(&root.0)
            .output()
            .unwrap();
        assert!(made.status.success(), "mklink: {made:?}");
        // The junction as the data folder's parent, for an existing and a new folder.
        private_directory(&link.0.join("state")).unwrap();
        private_directory(&link.0.join("new")).unwrap();
        assert!(root.0.join("new").is_dir());
        // And as the data folder itself.
        private_directory(&link.0).unwrap();
        drop(pin_private_directory(&link.0).unwrap());
    }

    #[test]
    fn a_pin_holds_an_existing_directory_and_never_creates_one() {
        let (root, state) = profile("child-pin");
        let pins = pin_private_child(&state).unwrap();
        assert!(fs::rename(&state, state.with_extension("moved")).is_err());
        drop(pins);
        assert!(pin_private_child(&root.0.join("absent")).is_err());
        assert!(!root.0.join("absent").exists());
    }

    #[test]
    fn directory_pin_enforces_delete_sharing_unlike_a_metadata_only_handle() {
        let root = Fixture(
            std::env::temp_dir().join(format!("frameleaf-share-pin-{}", uuid::Uuid::new_v4())),
        );
        private_directory(&root.0).unwrap();
        let parked = root.0.with_extension("parked");
        let _parked_cleanup = Fixture(parked.clone());
        let metadata_only = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(3)
            .custom_flags(
                FILE_FLAG_BACKUP_SEMANTICS
                    | FILE_FLAG_OPEN_REPARSE_POINT
                    | FILE_FLAG_OPEN_NO_RECALL,
            )
            .open(&root.0)
            .unwrap();
        fs::rename(&root.0, &parked)
            .expect("negative control: metadata-only handles do not pin the directory name");
        fs::rename(&parked, &root.0).unwrap();
        drop(metadata_only);
        let pin = open(&root.0).unwrap();
        assert!(
            fs::rename(&root.0, &parked).is_err(),
            "the admission handle must prevent replacement"
        );
        drop(pin);
        fs::rename(&root.0, &parked).expect("the pin must release delete sharing after admission");
    }

    #[test]
    fn private_creation_refuses_alias_components_without_creating_a_normalized_sibling() {
        let root = Fixture(
            std::env::temp_dir().join(format!("frameleaf-private-names-{}", uuid::Uuid::new_v4())),
        );
        private_directory(&root.0).unwrap();
        for name in ["aliased.", "aliased ", "aliased:stream"] {
            assert!(private_directory(&root.0.join(name)).is_err());
            assert!(!root.0.join(name).exists());
            assert!(!root.0.join("aliased").exists());
        }
    }

    #[test]
    fn private_creation_supports_long_captured_paths() {
        let root = Fixture(
            std::env::temp_dir().join(format!("frameleaf-long-private-{}", uuid::Uuid::new_v4())),
        );
        private_directory(&root.0).unwrap();
        let mut path = root.0.clone();
        for _ in 0..6 {
            path.push("private-state-component-with-unicode-旅行");
            private_directory(&path).unwrap();
        }
        assert!(path.as_os_str().encode_wide().count() > 260);
        fs::write(path.join("owned"), b"long private path").unwrap();
        private_directory(&root.0).unwrap();
    }

    #[test]
    fn impersonated_threads_refuse_private_storage_before_creation() {
        use windows_sys::Win32::Security::{
            CreateRestrictedToken, ImpersonateLoggedOnUser, RevertToSelf, DISABLE_MAX_PRIVILEGE,
            TOKEN_DUPLICATE,
        };
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                if unsafe { RevertToSelf() } == 0 {
                    std::process::abort();
                }
            }
        }
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "frameleaf-private-impersonation-{}",
            uuid::Uuid::new_v4()
        )));
        assert!(!fixture.0.exists());
        let mut raw = std::ptr::null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw)
            },
            0
        );
        let primary = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut raw = std::ptr::null_mut();
        assert_ne!(
            unsafe {
                CreateRestrictedToken(
                    primary.as_raw_handle(),
                    DISABLE_MAX_PRIVILEGE,
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    &mut raw,
                )
            },
            0
        );
        let restricted = unsafe { OwnedHandle::from_raw_handle(raw) };
        assert_ne!(
            unsafe { ImpersonateLoggedOnUser(restricted.as_raw_handle()) },
            0
        );
        let _revert = Revert;
        assert_eq!(current_user().unwrap_err(), ERROR);
        assert!(private_directory(&fixture.0).is_err());
        assert!(!fixture.0.exists());
    }
    #[test]
    fn retained_private_admission_pins_the_leaf_and_its_ancestors() {
        let root =
            std::env::temp_dir().join(format!("frameleaf-ancestry-pin-{}", uuid::Uuid::new_v4()));
        create_private_directory(&root).unwrap();
        let fixture = Fixture(root);
        let leaf = fixture.0.join("state");
        create_private_directory(&leaf).unwrap();
        let pins = pin_private_directory(&leaf).unwrap();
        assert!(fs::rename(&fixture.0, fixture.0.with_extension("moved")).is_err());
        assert!(fs::rename(&leaf, leaf.with_extension("moved")).is_err());
        assert!(fs::remove_dir(&leaf).is_err());
        fs::write(leaf.join("allowed"), b"synthetic state").unwrap();
        fs::remove_file(leaf.join("allowed")).unwrap();
        drop(pins);
        let moved = fixture.0.join("moved");
        fs::rename(&leaf, &moved).unwrap();
        fs::rename(&moved, &leaf).unwrap();
        let moved = fixture.0.with_extension("moved");
        fs::rename(&fixture.0, &moved).unwrap();
        fs::rename(&moved, &fixture.0).unwrap();
    }
    #[test]
    fn existing_private_admission_never_recreates_a_directory_removed_after_inspection() {
        let root = std::env::temp_dir().join(format!(
            "frameleaf-existing-private-{}",
            uuid::Uuid::new_v4()
        ));
        create_private_directory(&root).unwrap();
        crate::native_runtime::absolute_directory(&root).unwrap();
        fs::remove_dir(&root).unwrap();
        assert!(require_private_directory(&root).is_err());
        assert!(!root.exists());
    }
    #[test]
    fn exclusive_private_creation_refuses_existing_state_without_repair_or_deletion() {
        let root =
            std::env::temp_dir().join(format!("frameleaf-new-private-{}", uuid::Uuid::new_v4()));
        create_private_directory(&root).unwrap();
        let fixture = Fixture(root);
        let path = fixture.0.join("synthetic-state");
        fs::write(&path, b"retain").unwrap();
        let before = super::super::native::security(&open(&fixture.0).unwrap()).unwrap();
        assert!(create_private_directory(&fixture.0).is_err());
        assert_eq!(
            super::super::native::security(&open(&fixture.0).unwrap()).unwrap(),
            before
        );
        assert_eq!(fs::read(&path).unwrap(), b"retain");
        private_directory(&fixture.0).unwrap();
    }
}
