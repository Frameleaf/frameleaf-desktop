//! Approved, account-bound source reads into independent, verified staging bytes.
use crate::{
    camera_identity::MediaIdentity,
    connection::{normalize_server, DeviceIdentity, SavedConnection},
};
use cap_std::{
    ambient_authority,
    fs::{Dir, Metadata, OpenOptions},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CopyScope {
    version: u8,
    source_id: String,
    server: String,
    server_id: String,
    account_id: String,
    device_id: String,
    installation_id: String,
    root: String,
    root_identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    media: Option<MediaIdentity>,
    max_item_bytes: u64,
    allow_download: bool,
}
const LEGACY_ITEM_CAP: u64 = 2 * 1024 * 1024 * 1024;
/// FL-1268: no per-file ceiling. The largest integer that survives canonical JSON signing exactly.
pub(crate) const UNLIMITED_ITEM_BYTES: u64 = (1 << 53) - 1;
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CopyApproval {
    scope: CopyScope,
    signature: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StagedCopy {
    pub id: String,
    pub bytes: u64,
    pub sha256: String,
    pub file_created_at_ms: i64,
    pub file_modified_at_ms: i64,
    source_signature: String,
    source_stamp: String,
    relative: String,
    approval: CopyApproval,
    signature: String,
}
fn signed(
    identity: &DeviceIdentity,
    domain: &str,
    value: &impl Serialize,
) -> Result<String, String> {
    let bytes = serde_json_canonicalizer::to_vec(value).map_err(|_| "source_approval_invalid")?;
    Ok(identity.sign(&format!(
        "frameleaf-desktop/{domain}/v1\n{}",
        String::from_utf8(bytes).map_err(|_| "source_approval_invalid")?
    )))
}
fn cancel(cancelled: &AtomicBool) -> Result<(), String> {
    if cancelled.load(Ordering::Acquire) {
        Err("source_copy_cancelled".into())
    } else {
        Ok(())
    }
}
fn stamp(meta: &Metadata) -> Result<String, String> {
    let modified = match meta
        .modified()
        .map_err(|_| "source_identity_unavailable")?
        .into_std()
        .duration_since(std::time::UNIX_EPOCH)
    {
        Ok(duration) => duration.as_nanos().to_string(),
        Err(error) => format!("-{}", error.duration().as_nanos()),
    };
    #[cfg(unix)]
    let extra = {
        use cap_std::fs::MetadataExt;
        format!(
            "{}:{}:{}:{}",
            meta.dev(),
            meta.ino(),
            meta.ctime(),
            meta.ctime_nsec()
        )
    };
    #[cfg(windows)]
    let extra = {
        use cap_std::fs::MetadataExt;
        format!("{}:{}", meta.creation_time(), meta.file_attributes())
    };
    Ok(format!("{}:{modified}:{extra}", meta.len()))
}
pub(crate) fn opened_stamp(file: &cap_std::fs::File) -> Result<String, String> {
    let value = stamp(&file.metadata().map_err(|_| "source_identity_unavailable")?)?;
    #[cfg(unix)]
    {
        Ok(value)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FileIdInfo, GetFileInformationByHandleEx, FILE_ID_INFO,
        };
        // ReFS identity needs all 128 bits; a legacy 64-bit file index can collide.
        let mut info = std::mem::MaybeUninit::<FILE_ID_INFO>::zeroed();
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileIdInfo,
                info.as_mut_ptr().cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        } == 0
        {
            return Err("source_identity_unavailable".into());
        }
        let info = unsafe { info.assume_init() };
        let id: String = info
            .FileId
            .Identifier
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(format!(
            "{value}:file-id-v2:{}:{id}",
            info.VolumeSerialNumber
        ))
    }
}
fn path_stamp(dir: &Dir, relative: &Path, expected: &Metadata) -> Result<String, String> {
    #[cfg(unix)]
    {
        let _ = (dir, relative);
        stamp(expected)
    }
    #[cfg(windows)]
    {
        use cap_std::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES,
        };
        // Capture identity without reading or recalling original data before capacity admission.
        let mut options = OpenOptions::new();
        options
            .read(true)
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(7)
            .custom_flags(
                FILE_FLAG_OPEN_NO_RECALL
                    | FILE_FLAG_OPEN_REPARSE_POINT
                    | FILE_FLAG_BACKUP_SEMANTICS,
            );
        let file = dir
            .open_with(relative, &options)
            .map_err(|_| "source_identity_unavailable")?;
        let meta = file.metadata().map_err(|_| "source_identity_unavailable")?;
        if !meta.is_file() || is_link_handle(&file, &meta) || stamp(&meta)? != stamp(expected)? {
            #[cfg(test)]
            eprintln!(
                "source_identity/path_stamp expected={:?} opened={:?}",
                stamp(expected),
                stamp(&meta)
            );
            return Err("source_item_changed".into());
        }
        opened_stamp(&file)
    }
}
/// The same metadata identity used by the staging receipt, without opening original data.
pub(crate) fn watch_version(dir: &Dir, name: &Path, meta: &Metadata) -> Result<String, String> {
    Ok(version(&path_stamp(dir, name, meta)?, false))
}
pub(crate) fn camera_version(dir: &Dir, name: &Path, meta: &Metadata) -> Result<String, String> {
    Ok(version(&path_stamp(dir, name, meta)?, true))
}
fn fat_version(birth: &str, sha256: &str) -> String {
    format!(
        "{:x}",
        Sha256::digest(format!("linux-fat-file-v1\n{birth}\n{sha256}").as_bytes())
    )
}

fn fingerprint_camera_file(dir: &Dir, name: &Path, meta: &Metadata) -> Result<String, String> {
    let stamp = path_stamp(dir, name, meta)?;
    let mut file = staged_file(dir, name)?;
    if opened_stamp(&file)? != stamp {
        return Err("source_camera_changed".into());
    }
    let birth = crate::camera_identity::camera_file_birth(dir, &file)?;
    let mut hash = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0u8; 65536];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|_| "source_item_unavailable")?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        if bytes > meta.len() {
            return Err("source_camera_changed".into());
        }
        hash.update(&buffer[..count]);
    }
    unchanged(dir, name, &file, &stamp, meta.len(), bytes)?;
    if crate::camera_identity::camera_file_birth(dir, &file)? != birth {
        return Err("source_camera_changed".into());
    }
    Ok(fat_version(&birth, &format!("{:x}", hash.finalize())))
}

fn version(stamp: &str, camera: bool) -> String {
    #[cfg(unix)]
    if camera {
        // The mounted device number is ephemeral. The signed volume ID is checked separately.
        let mut parts = stamp.splitn(4, ':');
        if let (Some(bytes), Some(modified), Some(_device), Some(file)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            return format!(
                "{:x}",
                Sha256::digest(format!("{bytes}:{modified}:{file}").as_bytes())
            );
        }
    }
    #[cfg(not(unix))]
    let _ = camera;
    format!("{:x}", Sha256::digest(stamp.as_bytes()))
}
pub(crate) fn watchable(meta: &Metadata, observation: crate::source_metadata::Observation) -> bool {
    !meta.is_symlink()
        && !observation.unsupported_reparse
        && !matches!(
            observation.availability,
            crate::source_metadata::Availability::NeedsDownload
                | crate::source_metadata::Availability::NotReady
        )
}
pub(crate) fn root_identity(dir: &Dir) -> Result<String, String> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        let meta = dir.dir_metadata().map_err(|_| "source_root_unavailable")?;
        Ok(format!("{}:{}", meta.dev(), meta.ino()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };
        let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::zeroed();
        if unsafe { GetFileInformationByHandle(dir.as_raw_handle(), info.as_mut_ptr()) } == 0 {
            return Err("source_identity_unavailable".into());
        }
        let info = unsafe { info.assume_init() };
        Ok(format!(
            "{}:{}:{}",
            info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow
        ))
    }
}
pub(crate) fn available_bytes(dir: &Dir) -> Result<u64, String> {
    disk_space(dir).map(|(available, _)| available)
}
/// The bytes this person can still write to the disk a folder is on, and the size of that disk.
pub(crate) fn disk_space(dir: &Dir) -> Result<(u64, u64), String> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut info = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
        if unsafe { libc::fstatvfs(dir.as_raw_fd(), info.as_mut_ptr()) } != 0 {
            return Err("source_capacity_unavailable".into());
        }
        let info = unsafe { info.assume_init() };
        let bytes = |blocks: u128| {
            u64::try_from(blocks * u128::from(info.f_frsize))
                .map_err(|_| String::from("source_capacity_unavailable"))
        };
        Ok((
            bytes(u128::from(info.f_bavail))?,
            bytes(u128::from(info.f_blocks))?,
        ))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFinalPathNameByHandleW, FILE_NAME_OPENED,
        };
        let mut path = vec![0u16; 32768];
        let length = unsafe {
            GetFinalPathNameByHandleW(
                dir.as_raw_handle(),
                path.as_mut_ptr(),
                path.len() as u32,
                FILE_NAME_OPENED,
            )
        } as usize;
        if length == 0 || length >= path.len() - 1 {
            return Err("source_capacity_unavailable".into());
        }
        // GetDiskFreeSpaceEx requires a trailing separator for UNC share roots.
        if path[length - 1] != b'\\' as u16 {
            path[length] = b'\\' as u16;
            path[length + 1] = 0;
        }
        let mut available = 0;
        let mut total = 0;
        if unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                path.as_ptr(),
                &mut available,
                &mut total,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err("source_capacity_unavailable".into());
        }
        Ok((available, total))
    }
}
fn check_capacity(
    bytes: u64,
    source_free: u64,
    staging_free: u64,
    same_volume: bool,
    may_download: bool,
) -> Result<(), String> {
    const RESERVE: u64 = 256 * 1024 * 1024;
    let hydration = if may_download { bytes } else { 0 };
    let staging_required = bytes
        .checked_add(if same_volume { hydration } else { 0 })
        .and_then(|value| value.checked_add(RESERVE))
        .ok_or("source_capacity_insufficient")?;
    let source_required = hydration
        .checked_add(RESERVE)
        .ok_or("source_capacity_insufficient")?;
    if staging_free < staging_required || (may_download && source_free < source_required) {
        return Err("source_capacity_insufficient".into());
    }
    Ok(())
}
/// Staging always writes the copy to the staging volume. The source volume is written only when
/// its provider still has to download the original, so only then is its free space asked for: a
/// full camera card or disk can still be read.
fn admit_capacity(
    bytes: u64,
    availability: crate::source_metadata::Availability,
    same_volume: bool,
    source_free: impl FnOnce() -> Result<u64, String>,
    staging_free: impl FnOnce() -> Result<u64, String>,
) -> Result<(), String> {
    use crate::source_metadata::Availability;
    let may_download = matches!(
        availability,
        Availability::NeedsDownload | Availability::NotReady
    );
    check_capacity(
        bytes,
        if may_download { source_free()? } else { 0 },
        staging_free()?,
        same_volume,
        may_download,
    )
}
fn relative_path(path: &str) -> Result<&Path, String> {
    let path = Path::new(path);
    if !path
        .file_name()
        .and_then(|value| value.to_str())
        .is_some_and(crate::photo_sources::is_media_filename)
    {
        return Err("source_item_invalid".into());
    }
    if path.as_os_str().is_empty()
        || path.components().any(|part| {
            !matches!(part, Component::Normal(_))
                || part.as_os_str().to_string_lossy().starts_with('.')
                || [".photoslibrary", ".photolibrary", ".app", ".bundle"]
                    .iter()
                    .any(|suffix| {
                        part.as_os_str()
                            .to_string_lossy()
                            .to_lowercase()
                            .ends_with(suffix)
                    })
        })
    {
        return Err("source_item_invalid".into());
    }
    Ok(path)
}
/// Per-run cache avoiding redundant `/dev/disk/by-uuid` and `/proc/self/mountinfo` reads for
/// every file on Linux cameras while still checking directory identity (`dev:ino`) on each file.
#[derive(Default)]
pub(crate) struct CameraVolumeCache {
    verified: Option<(String, String, std::time::Instant)>,
    verified_parents: std::collections::HashSet<String>,
}

impl CopyApproval {
    pub(crate) fn source_id(&self) -> &str {
        &self.scope.source_id
    }
    pub(crate) fn fingerprint(&self) -> String {
        format!("{:x}", Sha256::digest(self.signature.as_bytes()))
    }
    pub(crate) fn root(&self) -> &Path {
        Path::new(&self.scope.root)
    }
    pub(crate) fn root_identity(&self) -> &str {
        &self.scope.root_identity
    }
    pub(crate) fn media(&self) -> Option<&MediaIdentity> {
        self.scope.media.as_ref()
    }
    pub(crate) fn open_source(&self, root: &Path) -> Result<Dir, String> {
        self.open_source_cached(root, None)
    }

    fn open_source_cached(
        &self,
        root: &Path,
        cache: Option<&mut CameraVolumeCache>,
    ) -> Result<Dir, String> {
        crate::native_runtime::unlinked_directory(root).map_err(|code| {
            match (self.media().is_some(), code.as_str()) {
                (true, "runtime_file_unavailable") => "source_camera_unavailable".into(),
                (true, "runtime_link_forbidden" | "runtime_root_invalid") => {
                    "source_camera_changed".into()
                }
                _ => code,
            }
        })?;
        let dir = Dir::open_ambient_dir(root, ambient_authority()).map_err(|_| {
            if self.media().is_some() {
                "source_camera_unavailable"
            } else {
                "source_root_unavailable"
            }
        })?;
        if let Some(media) = self.media() {
            let current_id = root_identity(&dir)?;
            let cached_hit = cache.as_ref().is_some_and(|c| {
                c.verified.as_ref().is_some_and(|(sig, id, at)| {
                    sig == &self.signature
                        && id == &current_id
                        && at.elapsed() < std::time::Duration::from_secs(5)
                })
            });
            if !cached_hit {
                media.require(&dir)?;
                if let Some(c) = cache {
                    c.verified = Some((
                        self.signature.clone(),
                        current_id,
                        std::time::Instant::now(),
                    ));
                    c.verified_parents.clear();
                }
            }
        } else if root != self.root() || root_identity(&dir)? != self.scope.root_identity {
            return Err("source_root_changed".into());
        }
        Ok(dir)
    }

    #[allow(dead_code)]
    pub(crate) fn require_camera_file(
        &self,
        root: &Dir,
        mounted_volume: &str,
        entry: &crate::photo_sources::SourceFile,
    ) -> Result<(), String> {
        self.require_camera_file_cached(root, mounted_volume, entry, None)
    }

    pub(crate) fn require_camera_file_cached(
        &self,
        root: &Dir,
        mounted_volume: &str,
        entry: &crate::photo_sources::SourceFile,
        verified_parents: Option<&mut std::collections::HashSet<String>>,
    ) -> Result<(), String> {
        let expected = entry
            .watch_version
            .as_deref()
            .ok_or("source_camera_changed")?;
        let (parent, name, meta) =
            self.camera_entry_metadata(root, mounted_volume, entry, verified_parents)?;
        // FAT inodes can change on remount. The staging copy verifies the signed content hash.
        if !self
            .media()
            .is_some_and(MediaIdentity::uses_content_fingerprint)
            && expected != camera_version(&parent, &name, &meta)?.as_str()
        {
            return Err("source_camera_changed".into());
        }
        Ok(())
    }

    /// Called only after the persisted consent has authorized reads for this exact root.
    pub(crate) fn bind_camera_fingerprints(
        &self,
        root: &Path,
        entries: &mut [crate::photo_sources::SourceFile],
    ) -> Result<(), String> {
        if !self
            .media()
            .is_some_and(MediaIdentity::uses_content_fingerprint)
        {
            return Ok(());
        }
        if !self.scope.allow_download {
            return Err("source_download_permission_required".into());
        }
        let root = self.open_source(root)?;
        let identity = root_identity(&root)?;
        let (volume, _) = identity
            .split_once(':')
            .ok_or("source_camera_identity_unavailable")?;
        let mut verified_parents = std::collections::HashSet::new();
        for entry in entries {
            let (parent, name, meta) =
                self.camera_entry_metadata(&root, volume, entry, Some(&mut verified_parents))?;
            if entry.watch_version.as_deref()
                != Some(camera_version(&parent, &name, &meta)?.as_str())
            {
                return Err("source_camera_changed".into());
            }
            entry.watch_version = Some(fingerprint_camera_file(&parent, &name, &meta)?);
        }
        Ok(())
    }

    fn camera_entry_metadata(
        &self,
        root: &Dir,
        mounted_volume: &str,
        entry: &crate::photo_sources::SourceFile,
        verified_parents: Option<&mut std::collections::HashSet<String>>,
    ) -> Result<(Dir, PathBuf, Metadata), String> {
        let (parent, name) = parent_dir(root, relative_path(&entry.relative)?)?;
        let fat = self
            .media()
            .is_some_and(MediaIdentity::uses_content_fingerprint);
        let parent_id = root_identity(&parent)?;
        if parent_id.split(':').next() != Some(mounted_volume) {
            return Err("source_camera_changed".into());
        }
        if fat {
            let already = verified_parents
                .as_ref()
                .is_some_and(|set| set.contains(&parent_id));
            if !already {
                if !crate::camera_identity::camera_mount_matches(root, &parent)? {
                    return Err("source_camera_changed".into());
                }
                if let Some(set) = verified_parents {
                    set.insert(parent_id);
                }
            }
        }
        let meta = parent
            .symlink_metadata(&name)
            .map_err(|_| "source_camera_changed")?;
        let item = crate::source_metadata::probe(&parent, &name, &meta)?;
        if !meta.is_file() || meta.len() != entry.bytes || item.excluded || !watchable(&meta, item)
        {
            return Err("source_camera_changed".into());
        }
        Ok((parent, name, meta))
    }

    pub(crate) fn validate_current(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
    ) -> Result<(), String> {
        self.validate(saved, identity)
    }
    pub fn approve(
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        root: &Path,
        max_item_bytes: u64,
        allow_download: bool,
    ) -> Result<Self, String> {
        Self::approve_folder(saved, identity, root, max_item_bytes, allow_download, false)
    }
    /// `library`: FL-1039, a Photos library's `originals` folder read for its catalog.
    pub(crate) fn approve_folder(
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        root: &Path,
        max_item_bytes: u64,
        allow_download: bool,
        library: bool,
    ) -> Result<Self, String> {
        // Reuse the preview's broad-root and package refusals, without opening media.
        if library {
            crate::photo_sources::library_inventory(root, 1)?;
        } else {
            crate::photo_sources::inventory(root, 1)?;
        }
        Self::approve_root(
            saved,
            identity,
            root,
            max_item_bytes,
            allow_download,
            None,
            None,
        )
    }

    pub(crate) fn approve_drop(
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        root: &Path,
        expected: &str,
    ) -> Result<Self, String> {
        Self::approve_root(
            saved,
            identity,
            root,
            UNLIMITED_ITEM_BYTES,
            true,
            Some(expected),
            None,
        )
    }

    pub(crate) fn approve_camera(
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        root: &Path,
        allow_download: bool,
        expected: &str,
        media: Option<MediaIdentity>,
    ) -> Result<Self, String> {
        Self::approve_root(
            saved,
            identity,
            root,
            UNLIMITED_ITEM_BYTES,
            allow_download,
            Some(expected),
            media,
        )
    }

    fn approve_root(
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        root: &Path,
        max_item_bytes: u64,
        allow_download: bool,
        expected: Option<&str>,
        media: Option<MediaIdentity>,
    ) -> Result<Self, String> {
        normalize_server(&saved.server)?;
        #[cfg(windows)]
        crate::native_runtime::unlinked_directory(root).map_err(|code| {
            if code == "runtime_link_forbidden" {
                "source_cloud_copy_pending".into()
            } else {
                code
            }
        })?;
        // Signed in, but the server has not registered this computer: not a saved approval's fault.
        if saved.device_id.as_deref().is_none_or(str::is_empty) {
            return Err("source_computer_unregistered".into());
        }
        if saved.server_id.is_empty()
            || saved.account_id.is_empty()
            || max_item_bytes == 0
            // Reserved: approvals signed with the old 2 GiB default are read as unlimited.
            || max_item_bytes == LEGACY_ITEM_CAP
            || max_item_bytes > UNLIMITED_ITEM_BYTES
        {
            return Err("source_approval_invalid".into());
        }
        let dir = Dir::open_ambient_dir(root, ambient_authority())
            .map_err(|_| "source_root_unavailable")?;
        if let Some(media) = &media {
            media.require(&dir)?;
        }
        let root_identity = root_identity(&dir)?;
        if expected.is_some_and(|expected| expected != root_identity) {
            return Err("source_root_changed".into());
        }
        let scope = CopyScope {
            version: 1,
            source_id: Uuid::new_v4().to_string(),
            server: saved.scope_server().to_owned(),
            server_id: saved.server_id.clone(),
            account_id: saved.account_id.clone(),
            device_id: saved.device_id.clone().unwrap(),
            installation_id: identity.installation_id.clone(),
            root: root.to_str().ok_or("source_root_invalid")?.into(),
            root_identity,
            media,
            max_item_bytes,
            allow_download,
        };
        Ok(Self {
            signature: signed(identity, "copy-approval", &scope)?,
            scope,
        })
    }
    fn validate(&self, saved: &SavedConnection, identity: &DeviceIdentity) -> Result<(), String> {
        let scope = &self.scope;
        // Canonical signing rounds larger integers, so a changed limit could share a signature.
        if scope.version != 1
            || scope.max_item_bytes == 0
            || scope.max_item_bytes > UNLIMITED_ITEM_BYTES
            || scope.server != saved.scope_server()
            || scope.server_id != saved.server_id
            || scope.account_id != saved.account_id
            || Some(&scope.device_id) != saved.device_id.as_ref()
            || scope.installation_id != identity.installation_id
            || self.signature != signed(identity, "copy-approval", scope)?
        {
            return Err("source_approval_invalid".into());
        }
        Ok(())
    }
    pub fn stage(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        relative: &str,
        destination: &Path,
        cancelled: &AtomicBool,
    ) -> Result<StagedCopy, String> {
        self.stage_to(
            saved,
            identity,
            relative,
            destination,
            &Uuid::new_v4().to_string(),
            None,
            None,
            None,
            cancelled,
            &|| Ok(()),
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_to(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        relative: &str,
        destination: &Path,
        stage_id: &str,
        expected_bytes: Option<u64>,
        expected_watch_version: Option<&str>,
        reconnected_root: Option<&Path>,
        cancelled: &AtomicBool,
        gate: &(dyn Fn() -> Result<(), String> + Sync),
    ) -> Result<StagedCopy, String> {
        self.stage_to_cached(
            saved,
            identity,
            relative,
            destination,
            stage_id,
            expected_bytes,
            expected_watch_version,
            reconnected_root,
            cancelled,
            gate,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_to_cached(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        relative: &str,
        destination: &Path,
        stage_id: &str,
        expected_bytes: Option<u64>,
        expected_watch_version: Option<&str>,
        reconnected_root: Option<&Path>,
        cancelled: &AtomicBool,
        gate: &(dyn Fn() -> Result<(), String> + Sync),
        mut camera_cache: Option<&mut CameraVolumeCache>,
    ) -> Result<StagedCopy, String> {
        if !Uuid::parse_str(stage_id).is_ok_and(|id| !id.is_nil() && id.to_string() == stage_id) {
            return Err("source_stage_invalid".into());
        }
        #[cfg(target_os = "macos")]
        let _no_materialization = expected_watch_version
            .map(|_| crate::photo_sources::metadata_only::Guard::new())
            .transpose()?;
        gate()?;
        self.validate(saved, identity)?;
        cancel(cancelled)?;
        if !self.scope.allow_download {
            return Err("source_download_permission_required".into());
        }
        let relative_path = relative_path(relative)?;
        let root = reconnected_root.unwrap_or_else(|| self.root());
        crate::native_runtime::absolute_directory(destination)?;
        if paths_overlap(destination, root) {
            return Err("source_staging_overlap".into());
        }
        let dir = self.open_source_cached(root, camera_cache.as_deref_mut())?;
        let mounted_root = self.media().map(|_| root_identity(&dir)).transpose()?;
        let root_meta = dir.dir_metadata().map_err(|_| "source_root_unavailable")?;
        if crate::source_metadata::probe(&dir, Path::new("."), &root_meta)?.excluded {
            return Err("source_item_excluded".into());
        }
        let fat = self
            .media()
            .is_some_and(MediaIdentity::uses_content_fingerprint);
        let (parent, name) = parent_dir(&dir, relative_path)?;
        let parent_id = if fat || mounted_root.is_some() {
            Some(root_identity(&parent)?)
        } else {
            None
        };
        if fat {
            if expected_watch_version.is_none() {
                return Err("source_camera_changed".into());
            }
            let pid = parent_id.as_ref().unwrap();
            let already = camera_cache
                .as_ref()
                .is_some_and(|c| c.verified_parents.contains(pid));
            if !already {
                if !crate::camera_identity::camera_mount_matches(&dir, &parent)? {
                    return Err("source_camera_changed".into());
                }
                if let Some(c) = camera_cache {
                    c.verified_parents.insert(pid.clone());
                }
            }
        }
        let dir = parent;
        if let Some(root_identity_string) = mounted_root {
            if parent_id.as_deref().and_then(|s| s.split(':').next())
                != root_identity_string.split(':').next()
            {
                return Err("source_camera_changed".into());
            }
        }
        let relative_path = name.as_path();
        let before = dir
            .symlink_metadata(relative_path)
            .map_err(|_| "source_item_unavailable")?;
        if !before.is_file() || before.is_symlink() || before.len() == 0 {
            return Err("source_item_invalid".into());
        }
        let availability = crate::source_metadata::probe(&dir, relative_path, &before)?;
        if availability.unsupported_reparse {
            return Err("source_item_invalid".into());
        }
        if availability.excluded {
            return Err("source_item_excluded".into());
        }
        if expected_bytes.is_some_and(|bytes| bytes != before.len()) {
            return Err("source_item_changed".into());
        }
        // Approvals signed before FL-1268 carry the old 2 GiB default, which is no longer a per-file limit.
        if self.scope.max_item_bytes != LEGACY_ITEM_CAP && before.len() > self.scope.max_item_bytes
        {
            return Err("source_copy_budget_exceeded".into());
        }
        if expected_watch_version.is_some() && !watchable(&before, availability) {
            return Err("source_item_changed".into());
        }
        let source_stamp = path_stamp(&dir, relative_path, &before)?;
        if !fat
            && expected_watch_version
                .is_some_and(|expected| expected != version(&source_stamp, self.media().is_some()))
        {
            return Err("source_item_changed".into());
        }
        let staging = Dir::open_ambient_dir(destination, ambient_authority())
            .map_err(|_| "source_stage_unavailable")?;
        // shortcut: volume IDs do not reveal shared APFS pools; add pool admission before parallel imports.
        let source_volume = match parent_id {
            Some(id) => id,
            None => root_identity(&dir)?,
        };
        let staging_volume = root_identity(&staging)?;
        admit_capacity(
            before.len(),
            availability.availability,
            source_volume.split(':').next() == staging_volume.split(':').next(),
            || available_bytes(&dir),
            || available_bytes(&staging),
        )?;
        let options = no_follow_options(false);
        #[cfg(windows)]
        let options = {
            use cap_std::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT,
            };
            let mut options = options;
            if expected_watch_version.is_some() {
                options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL);
            } else if matches!(
                availability.availability,
                crate::source_metadata::Availability::Available
                    | crate::source_metadata::Availability::NeedsDownload
                    | crate::source_metadata::Availability::NotReady
            ) {
                // Valid Cloud Files placeholder (already verified by probe not to be a link or
                // unsupported reparse point): omit FILE_FLAG_OPEN_REPARSE_POINT so reads can
                // hydrate/stream the real file content.
                options.custom_flags(0);
            }
            options
        };
        let mut source = dir
            .open_with(relative_path, &options)
            .map_err(|_| "source_item_unavailable")?;
        let opened = source.metadata().map_err(|_| "source_item_unavailable")?;
        if !opened.is_file()
            || is_link_handle(&source, &opened)
            || opened_stamp(&source)? != source_stamp
        {
            #[cfg(test)]
            eprintln!(
                "source_identity/stage_open expected={source_stamp} opened={:?}",
                opened_stamp(&source)
            );
            return Err("source_item_changed".into());
        }
        let birth = fat
            .then(|| crate::camera_identity::camera_file_birth(&dir, &source))
            .transpose()?;
        let id = stage_id.to_string();
        let path = destination.join(&id);
        crate::runtime_store::create_private_directory(&path)
            .map_err(|_| "source_stage_unavailable")?;
        let mut cleanup = Partial(Some(path.clone()));
        crate::runtime_store::private_directory(&path).map_err(|_| "source_stage_unavailable")?;
        let mut output = fs::OpenOptions::new();
        output.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            output.mode(0o600);
        }
        let mut output = output
            .open(path.join("original"))
            .map_err(|_| "source_stage_unavailable")?;
        let mut bytes = 0u64;
        let mut hash = Sha256::new();
        let mut buffer = [0u8; 65536];
        let mut next_check = 0;
        loop {
            cancel(cancelled)?;
            if bytes >= next_check {
                gate()?;
                next_check = bytes + 1024 * 1024;
            }
            let count = source
                .read(&mut buffer)
                .map_err(|_| "source_copy_interrupted")?;
            if count == 0 {
                break;
            }
            bytes += count as u64;
            if bytes > before.len() {
                return Err("source_item_changed".into());
            }
            output
                .write_all(&buffer[..count])
                .map_err(|_| "source_stage_write_failed")?;
            hash.update(&buffer[..count]);
        }
        cancel(cancelled)?;
        gate()?;
        unchanged(
            &dir,
            relative_path,
            &source,
            &source_stamp,
            before.len(),
            bytes,
        )?;
        let sha256 = format!("{:x}", hash.finalize());
        let source_stamp = if let Some(birth) = birth {
            let portable = fat_version(&birth, &sha256);
            if crate::camera_identity::camera_file_birth(&dir, &source)? != birth
                || expected_watch_version != Some(portable.as_str())
            {
                return Err("source_camera_changed".into());
            }
            portable
        } else {
            source_stamp
        };
        output.sync_all().map_err(|_| "source_stage_write_failed")?;
        drop(output);
        let approval = self.clone();
        let mut result = StagedCopy {
            id,
            bytes,
            sha256,
            file_modified_at_ms: milliseconds(
                before
                    .modified()
                    .map_err(|_| "source_identity_unavailable")?
                    .into_std(),
            )?,
            file_created_at_ms: milliseconds(
                before
                    .created()
                    .or_else(|_| before.modified())
                    .map_err(|_| "source_identity_unavailable")?
                    .into_std(),
            )?,
            source_signature: self.signature.clone(),
            source_stamp,
            relative: relative.into(),
            approval,
            signature: String::new(),
        };
        result.signature = result.sign(identity)?;
        let data = serde_json::to_vec(&result).map_err(|_| "source_stage_write_failed")?;
        let mut receipt = fs::OpenOptions::new();
        receipt.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            receipt.mode(0o600);
        }
        // Written whole beside it first: a power cut must not leave half a receipt, which
        // would keep this file from ever being staged again.
        let partial = path.join("receipt.json.tmp");
        let mut receipt = receipt
            .open(&partial)
            .map_err(|_| "source_stage_write_failed")?;
        receipt
            .write_all(&data)
            .and_then(|_| receipt.sync_all())
            .map_err(|_| "source_stage_write_failed")?;
        drop(receipt);
        fs::rename(&partial, path.join("receipt.json")).map_err(|_| "source_stage_write_failed")?;
        cleanup.0.take();
        Ok(result)
    }
}
struct Partial(Option<std::path::PathBuf>);
impl Drop for Partial {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_dir_all(path);
        }
    }
}
impl StagedCopy {
    pub(crate) fn matches_entry(&self, relative: &str, bytes: u64) -> bool {
        self.relative == relative && self.bytes == bytes
    }
    pub(crate) fn resource_key(&self) -> String {
        format!(
            "{:x}",
            Sha256::digest(format!("{}\n{}", self.source_signature, self.relative).as_bytes())
        )
    }
    pub(crate) fn version(&self) -> String {
        if self
            .approval
            .media()
            .is_some_and(MediaIdentity::uses_content_fingerprint)
        {
            return self.source_stamp.clone();
        }
        version(&self.source_stamp, self.approval.media().is_some())
    }
    pub(crate) fn release(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        destination: &Path,
    ) -> Result<(), String> {
        self.approval.validate(saved, identity)?;
        if self.signature != self.sign(identity)?
            || Uuid::parse_str(&self.id)
                .map_err(|_| "source_stage_invalid")?
                .to_string()
                != self.id
        {
            return Err("source_stage_invalid".into());
        }
        release_stage(destination, &self.id)
    }
    pub(crate) fn source_id(&self) -> &str {
        self.approval.source_id()
    }
    pub(crate) fn filename(&self) -> Result<&str, String> {
        relative_path(&self.relative)?
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| "source_item_invalid".into())
    }

    pub fn restore(
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        destination: &Path,
        id: &str,
    ) -> Result<Self, String> {
        if Uuid::parse_str(id)
            .map_err(|_| "source_stage_invalid")?
            .to_string()
            != id
        {
            return Err("source_stage_invalid".into());
        }
        crate::native_runtime::absolute_directory(&destination.join(id))?;
        let dir = Dir::open_ambient_dir(destination, ambient_authority())
            .map_err(|_| "source_stage_unavailable")?;
        let file = staged_file(&dir, &Path::new(id).join("receipt.json"))?;
        let mut bytes = Vec::new();
        file.take(262_145)
            .read_to_end(&mut bytes)
            .map_err(|_| "source_stage_unavailable")?;
        if bytes.len() > 262_144 {
            return Err("source_stage_invalid".into());
        }
        let copy: Self = serde_json::from_slice(&bytes).map_err(|_| "source_stage_invalid")?;
        if copy.id != id {
            return Err("source_stage_invalid".into());
        }
        copy.verify(saved, identity, destination)?;
        Ok(copy)
    }
    fn sign(&self, identity: &DeviceIdentity) -> Result<String, String> {
        signed(
            identity,
            "copy-stage",
            &(
                &self.id,
                self.bytes,
                &self.sha256,
                self.file_created_at_ms,
                self.file_modified_at_ms,
                &self.source_signature,
                &self.source_stamp,
                &self.relative,
            ),
        )
    }
    pub fn verify(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        destination: &Path,
    ) -> Result<cap_std::fs::File, String> {
        self.open(saved, identity, destination, true)
    }
    pub(crate) fn validate_receipt(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
    ) -> Result<(), String> {
        self.approval.validate(saved, identity)?;
        if Uuid::parse_str(&self.id)
            .map_err(|_| "source_stage_invalid")?
            .to_string()
            != self.id
            || self.source_signature != self.approval.signature
            || self.signature != self.sign(identity)?
        {
            return Err("source_stage_invalid".into());
        }
        Ok(())
    }
    /// Opens the staged original after receipt validation. `every_byte` reads it all against the
    /// receipt's hash; without it only the size is compared.
    pub(crate) fn open_staged_file(
        &self,
        destination: &Path,
        every_byte: bool,
    ) -> Result<cap_std::fs::File, String> {
        crate::native_runtime::absolute_directory(destination)?;
        let dir = Dir::open_ambient_dir(destination, ambient_authority())
            .map_err(|_| "source_stage_unavailable")?;
        crate::native_runtime::absolute_directory(&destination.join(&self.id))?;
        let relative = Path::new(&self.id).join("original");
        let mut file = staged_file(&dir, &relative)?;
        if !every_byte {
            let size = file.metadata().map_err(|_| "source_stage_unavailable")?;
            return match size.len() == self.bytes {
                true => Ok(file),
                false => Err("source_stage_changed".into()),
            };
        }
        let mut hash = Sha256::new();
        let mut bytes = 0u64;
        let mut buffer = [0u8; 65536];
        loop {
            let count = file
                .read(&mut buffer)
                .map_err(|_| "source_stage_unavailable")?;
            if count == 0 {
                break;
            }
            bytes += count as u64;
            if bytes > self.bytes {
                return Err("source_stage_changed".into());
            }
            hash.update(&buffer[..count]);
        }
        if bytes != self.bytes || format!("{:x}", hash.finalize()) != self.sha256 {
            return Err("source_stage_changed".into());
        }
        file.rewind().map_err(|_| "source_stage_unavailable")?;
        Ok(file)
    }
    /// The staged original, its signed receipt checked. `every_byte` reads it all against the
    /// receipt's hash; without it only the size is compared, for a copy already read once (the
    /// server compares the hash of what it receives before it keeps anything).
    #[allow(dead_code)]
    pub(crate) fn open(
        &self,
        saved: &SavedConnection,
        identity: &DeviceIdentity,
        destination: &Path,
        every_byte: bool,
    ) -> Result<cap_std::fs::File, String> {
        self.validate_receipt(saved, identity)?;
        self.open_staged_file(destination, every_byte)
    }
}

fn no_follow_options(directory: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.custom_flags(
            libc::O_NOFOLLOW | libc::O_NONBLOCK | if directory { libc::O_DIRECTORY } else { 0 },
        );
    }
    #[cfg(windows)]
    {
        use cap_std::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        options.share_mode(1).custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | if directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
        );
    }
    options
}
fn link(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.is_symlink()
}
#[cfg(windows)]
fn is_unsupported_reparse_handle(file: &cap_std::fs::File, meta: &Metadata) -> bool {
    use cap_std::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::{
        CloudFilters::CfGetPlaceholderStateFromAttributeTag,
        FileSystem::{FileAttributeTagInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_TAG_INFO},
    };
    if meta.file_attributes() & 0x400 == 0 {
        return false;
    }
    let mut info = std::mem::MaybeUninit::<FILE_ATTRIBUTE_TAG_INFO>::uninit();
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            info.as_mut_ptr().cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    } == 0
    {
        return true;
    }
    let info = unsafe { info.assume_init() };
    let state =
        unsafe { CfGetPlaceholderStateFromAttributeTag(info.FileAttributes, info.ReparseTag) };
    let valid_placeholder = state != u32::MAX && state & 1 != 0;
    !valid_placeholder
}
/// Like `link()`, but allows valid Windows Cloud Files (OneDrive) placeholders while still
/// rejecting symlinks, junctions, mount points, and unknown reparse points.
fn is_link_handle(file: &cap_std::fs::File, meta: &Metadata) -> bool {
    #[cfg(windows)]
    if is_unsupported_reparse_handle(file, meta) {
        return true;
    }
    #[cfg(not(windows))]
    let _ = file;
    meta.is_symlink()
}
pub(crate) fn parent_dir(root: &Dir, relative: &Path) -> Result<(Dir, std::path::PathBuf), String> {
    let mut dir = root.try_clone().map_err(|_| "source_item_unavailable")?;
    let parts: Vec<_> = relative.components().collect();
    let (leaf, parents) = parts.split_last().ok_or("source_item_invalid")?;
    if !matches!(leaf, Component::Normal(_)) {
        return Err("source_item_invalid".into());
    }
    for part in parents {
        if !matches!(part, Component::Normal(_)) {
            return Err("source_item_invalid".into());
        }
        let before = dir
            .symlink_metadata(part.as_os_str())
            .map_err(|_| "source_item_unavailable")?;
        if crate::source_metadata::probe(&dir, Path::new(part.as_os_str()), &before)?.excluded {
            return Err("source_item_excluded".into());
        }
        let child = dir
            .open_with(part.as_os_str(), &no_follow_options(true))
            .map_err(|_| "source_item_invalid")?;
        let meta = child.metadata().map_err(|_| "source_item_unavailable")?;
        if !meta.is_dir() || is_link_handle(&child, &meta) {
            return Err("source_item_invalid".into());
        }
        dir = Dir::from_std_file(child.into_std());
    }
    Ok((dir, leaf.as_os_str().into()))
}
pub(crate) fn staged_file(dir: &Dir, relative: &Path) -> Result<cap_std::fs::File, String> {
    let (dir, name) = parent_dir(dir, relative)?;
    let meta = dir
        .symlink_metadata(&name)
        .map_err(|_| "source_stage_unavailable")?;
    if !meta.is_file() || link(&meta) {
        return Err("source_stage_invalid".into());
    }
    let file = dir
        .open_with(&name, &no_follow_options(false))
        .map_err(|_| "source_stage_unavailable")?;
    let opened = file.metadata().map_err(|_| "source_stage_unavailable")?;
    if !opened.is_file() || link(&opened) {
        return Err("source_stage_invalid".into());
    }
    Ok(file)
}

pub(crate) fn unchanged(
    dir: &Dir,
    relative: &Path,
    source: &cap_std::fs::File,
    before: &str,
    expected: u64,
    copied: u64,
) -> Result<(), String> {
    if copied != expected
        || opened_stamp(source)? != before
        || path_stamp(
            dir,
            relative,
            &dir.symlink_metadata(relative)
                .map_err(|_| "source_item_changed")?,
        )? != before
    {
        #[cfg(test)]
        eprintln!("source_identity/unchanged expected={before} opened={:?} named={:?} expected_bytes={expected} copied={copied}", opened_stamp(source), dir.symlink_metadata(relative).and_then(|meta| stamp(&meta).map_err(std::io::Error::other)));
        return Err("source_item_changed".into());
    }
    Ok(())
}
fn milliseconds(value: std::time::SystemTime) -> Result<i64, String> {
    let value = match value.duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => {
            i128::try_from(duration.as_millis()).map_err(|_| "source_identity_unavailable")?
        }
        Err(error) => -i128::try_from(error.duration().as_millis())
            .map_err(|_| "source_identity_unavailable")?,
    };
    if !(-9_007_199_254_740_991..=9_007_199_254_740_991).contains(&value) {
        return Err("source_identity_unavailable".into());
    }
    i64::try_from(value).map_err(|_| "source_identity_unavailable".into())
}

/// Only app-owned named files are removed; unexpected data or links are retained for attention.
pub(crate) fn release_stage(destination: &Path, id: &str) -> Result<(), String> {
    if !Uuid::parse_str(id).is_ok_and(|value| !value.is_nil() && value.to_string() == id) {
        return Err("source_stage_invalid".into());
    }
    crate::native_runtime::absolute_directory(destination)?;
    let root = Dir::open_ambient_dir(destination, ambient_authority())
        .map_err(|_| "source_stage_unavailable")?;
    match root.symlink_metadata(id) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(meta) if meta.is_dir() && !link(&meta) => {}
        _ => return Err("source_stage_invalid".into()),
    }
    let dir = root.open_dir(id).map_err(|_| "source_stage_unavailable")?;
    for name in ["original", "receipt.json", "receipt.json.tmp"] {
        match dir.symlink_metadata(name) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(meta) if meta.is_file() && !link(&meta) => dir
                .remove_file(name)
                .map_err(|_| "source_cache_cleanup_pending")?,
            _ => return Err("source_stage_invalid".into()),
        }
    }
    // Windows directory handles deny deletion until closed.
    drop(dir);
    root.remove_dir(id)
        .map_err(|_| "source_cache_cleanup_pending")?;
    #[cfg(unix)]
    {
        std::fs::File::open(destination)
            .and_then(|file| file.sync_all())
            .map_err(|_| "source_cache_cleanup_pending")?;
    }
    Ok(())
}

/// Releases every staged copy left in a staging directory whose run can no longer use it.
/// Only the app's own staging entries are examined; a source folder is never passed here.
pub(crate) fn release_stages(destination: &Path) {
    let Ok(entries) = fs::read_dir(destination) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(id) = entry.file_name().to_str() {
            // Anything unexpected is kept for attention, exactly as for a single release.
            let _ = release_stage(destination, id);
        }
    }
}

/// A path with its links followed. What does not exist yet is appended to its nearest
/// existing ancestor, so a folder still to be created compares like one that exists.
fn resolved(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut current = path;
    loop {
        if let Ok(real) = fs::canonicalize(current) {
            return tail.iter().rev().fold(real, |path, part| path.join(part));
        }
        match (current.parent(), current.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name);
                current = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}
/// Whether one directory is, or holds, the other once links are followed: a staging folder
/// linked into the photo source overlaps it whatever the two paths are called.
pub(crate) fn paths_overlap(a: &Path, b: &Path) -> bool {
    let (a, b) = (resolved(a), resolved(b));
    a.starts_with(&b) || b.starts_with(&a)
}
#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn a_staging_folder_linked_into_the_source_overlaps_it() {
        let root = std::env::temp_dir().join(format!("frameleaf-overlap-{}", Uuid::new_v4()));
        let (source, elsewhere) = (root.join("source"), root.join("elsewhere"));
        fs::create_dir_all(source.join("inside")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(source.join("inside"), root.join("stage")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, root.join("moved")).unwrap();
        assert!(paths_overlap(&root.join("stage"), &source));
        assert!(paths_overlap(
            &root.join("stage").join("not-made-yet"),
            &source
        ));
        assert!(!paths_overlap(&root.join("moved"), &source));
        assert!(paths_overlap(&source.join("not-made-yet"), &source));
        fs::remove_dir_all(root).unwrap();
    }

    use super::*;
    #[cfg(unix)]
    #[test]
    fn camera_version_survives_a_changed_mount_device_but_keeps_file_identity() {
        let original = "10:123:5:81:2:7";
        let remount = "10:123:9:81:2:7";
        assert_eq!(version(original, true), version(remount, true));
        assert_ne!(version(original, false), version(remount, false));
        assert_ne!(version(original, true), version("10:123:5:82:2:7", true));
        assert_ne!(version(original, true), version("10:123:5:81:2:8", true));
    }

    #[cfg(windows)]
    #[test]
    fn fresh_windows_source_metadata_matches_opened_handles() {
        for iteration in 0..64 {
            let path = std::env::temp_dir().join(format!("frameleaf-fresh-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            let cleanup = Partial(Some(path.clone()));
            fs::write(path.join("旅行.jpg"), b"abcdefghij").unwrap();
            let dir = Dir::open_ambient_dir(&path, ambient_authority()).unwrap();
            let root = dir.dir_metadata().unwrap();
            crate::source_metadata::probe(&dir, Path::new("."), &root)
                .unwrap_or_else(|code| panic!("iteration={iteration} root probe: {code}"));
            let name = Path::new("旅行.jpg");
            let before = dir.symlink_metadata(name).unwrap();
            crate::source_metadata::probe(&dir, name, &before)
                .unwrap_or_else(|code| panic!("iteration={iteration} file probe: {code}"));
            let expected = path_stamp(&dir, name, &before)
                .unwrap_or_else(|code| panic!("iteration={iteration} path stamp: {code}"));
            let file = dir.open_with(name, &no_follow_options(false)).unwrap();
            assert_eq!(
                opened_stamp(&file).unwrap(),
                expected,
                "iteration={iteration}"
            );
            unchanged(&dir, name, &file, &expected, 10, 10)
                .unwrap_or_else(|code| panic!("iteration={iteration} after read: {code}"));
            drop(file);
            drop(dir);
            drop(cleanup);
        }
    }
    #[test]
    fn opened_source_identity_survives_reopen_and_distinguishes_another_file() {
        let path = std::env::temp_dir().join(format!("frameleaf-identity-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        let cleanup = Partial(Some(path.clone()));
        fs::write(path.join("first.jpg"), b"original").unwrap();
        fs::write(path.join("second.jpg"), b"replaced").unwrap();
        let dir = Dir::open_ambient_dir(&path, ambient_authority()).unwrap();
        let first = dir.open("first.jpg").unwrap();
        let second = dir.open("second.jpg").unwrap();
        #[cfg(windows)]
        {
            use cap_std::fs::MetadataExt;
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::{Foundation::FILETIME, Storage::FileSystem::SetFileTime};
            let meta = first.metadata().unwrap();
            let time = |value: u64| FILETIME {
                dwLowDateTime: value as u32,
                dwHighDateTime: (value >> 32) as u32,
            };
            let writable = fs::OpenOptions::new()
                .write(true)
                .open(path.join("second.jpg"))
                .unwrap();
            assert_ne!(
                unsafe {
                    SetFileTime(
                        writable.as_raw_handle(),
                        &time(meta.creation_time()),
                        std::ptr::null(),
                        &time(meta.last_write_time()),
                    )
                },
                0
            );
            drop(writable);
            assert_eq!(
                stamp(&first.metadata().unwrap()).unwrap(),
                stamp(&second.metadata().unwrap()).unwrap()
            );
        }
        let before = opened_stamp(&first).unwrap();
        assert_eq!(
            before,
            path_stamp(&dir, Path::new("first.jpg"), &first.metadata().unwrap()).unwrap()
        );
        unchanged(&dir, Path::new("first.jpg"), &first, &before, 8, 8).unwrap();
        assert_eq!(
            before,
            opened_stamp(&dir.open("first.jpg").unwrap()).unwrap()
        );
        assert_ne!(before, opened_stamp(&second).unwrap());
        #[cfg(unix)]
        assert_eq!(before, stamp(&first.metadata().unwrap()).unwrap());
        fs::rename(path.join("second.jpg"), path.join("first.jpg")).unwrap();
        assert_eq!(
            unchanged(&dir, Path::new("first.jpg"), &first, &before, 8, 8).unwrap_err(),
            "source_item_changed"
        );
        drop(first);
        drop(second);
        drop(dir);
        drop(cleanup);
    }
    #[test]
    fn stage_release_removes_only_owned_files_and_is_retryable() {
        let path = std::env::temp_dir().join(format!("frameleaf-release-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        let cleanup = Partial(Some(path.clone()));
        let path = fs::canonicalize(path).unwrap();
        let id = Uuid::new_v4().to_string();
        let stage = path.join(&id);
        fs::create_dir(&stage).unwrap();
        fs::write(stage.join("original"), b"staged original").unwrap();
        fs::write(stage.join("receipt.json"), b"receipt").unwrap();
        fs::write(stage.join("unexpected"), b"retain").unwrap();
        assert_eq!(
            release_stage(&path, &id).err().as_deref(),
            Some("source_cache_cleanup_pending")
        );
        assert_eq!(fs::read(stage.join("unexpected")).unwrap(), b"retain");
        fs::remove_file(stage.join("unexpected")).unwrap();
        release_stage(&path, &id).unwrap();
        assert!(!stage.exists());
        release_stage(&path, &id).unwrap();
        drop(cleanup);
    }
    #[test]
    fn capacity_accounts_for_original_and_stage_on_shared_volume() {
        const RESERVE: u64 = 256 * 1024 * 1024;
        assert!(check_capacity(100, 100 + RESERVE, 100 + RESERVE, true, true).is_err());
        assert!(check_capacity(100, 200 + RESERVE, 200 + RESERVE, true, true).is_ok());
        assert!(check_capacity(100, 100 + RESERVE, 100 + RESERVE, false, true).is_ok());
        assert!(check_capacity(100, 99 + RESERVE, 100 + RESERVE, false, true).is_err());
        assert!(check_capacity(100, 0, 100 + RESERVE, false, false).is_ok());
        assert!(check_capacity(100, 0, 99 + RESERVE, false, false).is_err());
        assert!(check_capacity(u64::MAX, u64::MAX, u64::MAX, true, true).is_err());
    }
    #[test]
    fn capacity_is_checked_on_the_staging_volume_so_a_full_source_can_be_imported() {
        use crate::source_metadata::Availability;
        const RESERVE: u64 = 256 * 1024 * 1024;
        // A local original is only read: the source volume is not even queried.
        for availability in [Availability::Unknown, Availability::Available] {
            admit_capacity(
                100,
                availability,
                false,
                || panic!("the source volume is not written"),
                || Ok(100 + RESERVE),
            )
            .unwrap();
            assert_eq!(
                admit_capacity(
                    100,
                    availability,
                    false,
                    || Ok(u64::MAX),
                    || Ok(99 + RESERVE)
                )
                .unwrap_err(),
                "source_capacity_insufficient"
            );
        }
        // A cloud-only original is downloaded into its own folder before it can be copied.
        for availability in [Availability::NeedsDownload, Availability::NotReady] {
            assert_eq!(
                admit_capacity(100, availability, false, || Ok(0), || Ok(u64::MAX)).unwrap_err(),
                "source_capacity_insufficient"
            );
            admit_capacity(
                100,
                availability,
                false,
                || Ok(100 + RESERVE),
                || Ok(100 + RESERVE),
            )
            .unwrap();
        }
        assert_eq!(
            admit_capacity(
                100,
                Availability::Unknown,
                false,
                || Ok(0),
                || Err("source_capacity_unavailable".into())
            )
            .unwrap_err(),
            "source_capacity_unavailable"
        );
    }
    #[test]
    fn capacity_uses_the_open_directory_volume() {
        let root = Dir::open_ambient_dir(std::env::temp_dir(), ambient_authority()).unwrap();
        assert!(available_bytes(&root).unwrap() > 0);
    }
    #[test]
    fn source_version_change_is_rejected_before_staging_publication() {
        let path = std::env::temp_dir().join(format!("frameleaf-copy-version-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        let cleanup = Partial(Some(path.clone()));
        fs::write(path.join("photo.jpg"), b"original").unwrap();
        let root = Dir::open_ambient_dir(&path, ambient_authority()).unwrap();
        let source = root.open("photo.jpg").unwrap();
        let before = stamp(&source.metadata().unwrap()).unwrap();
        // The new content has the same length, so only the file's times tell the versions
        // apart. Kernels without fine-grained timestamps (Ubuntu 22.04) stamp both writes with
        // the same timer tick when they follow each other at once.
        std::thread::sleep(std::time::Duration::from_millis(50));
        fs::write(path.join("photo.jpg"), b"modified").unwrap();
        assert_eq!(
            unchanged(&root, Path::new("photo.jpg"), &source, &before, 8, 8)
                .err()
                .as_deref(),
            Some("source_item_changed")
        );
        drop(source);
        drop(root);
        drop(cleanup);
    }
}
