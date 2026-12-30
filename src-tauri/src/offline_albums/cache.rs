use super::remote::{self, Library, Plan, CHUNK};
use crate::{connection::SavedConnection, credentials, runtime_store};
use futures_util::stream::{self, StreamExt};
use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const LEGACY_KEY: &str = "offline-albums-key";
const LEGACY_ROOT: &str = "offline-albums";
const SCOPED_ROOT: &str = "offline-albums-by-session";
pub(super) const CAP: u64 = 2 * 1024 * 1024 * 1024;
pub(super) const GRACE_SECONDS: u64 = 24 * 60 * 60;
const OVERHEAD: u64 = 12 + 16;
const MAX_MANIFEST: u64 = 1024 * 1024;
const MAX_ALBUMS: usize = 16;
pub(super) const MAX_RANGE: u64 = 4 * CHUNK as u64;
const ERROR: &str = "offline_album_storage_unavailable";

enum ManifestError {
    Corrupt,
    Operational(String),
}
impl ManifestError {
    fn into_code(self) -> String {
        match self {
            Self::Corrupt => ERROR.into(),
            Self::Operational(code) => code,
        }
    }
}

#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
struct Credential {
    scope: [u8; 32],
    key: [u8; 32],
}

fn scope(saved: &SavedConnection) -> Result<[u8; 32], String> {
    let server = crate::connection::normalize_server(saved.scope_server())?;
    let binding = Zeroizing::new(
        serde_json::to_vec(&(
            &saved.server_id,
            &saved.account_id,
            server.as_str(),
            &saved.token,
        ))
        .map_err(|_| ERROR)?,
    );
    Ok(Sha256::digest(binding.as_slice()).into())
}

/// Non-secret selectors for the exact scoped and legacy caches, even after credential loss.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct CleanupScope {
    id: String,
    legacy: [u8; 32],
}

impl CleanupScope {
    pub(crate) fn from_saved(saved: &SavedConnection) -> Result<Self, String> {
        Ok(Self {
            id: crate::connection::photo_session_scope(saved),
            legacy: scope(saved)?,
        })
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }
}

pub(super) struct Cache {
    base: PathBuf,
    root: PathBuf,
    #[allow(dead_code)]
    key: Credential,
    aead: Arc<LessSafeKey>,
}

fn seal_with(
    aead: &LessSafeKey,
    file: &mut File,
    binding: &str,
    mut plaintext: Vec<u8>,
) -> Result<(), String> {
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(binding),
        &mut plaintext,
    )
    .map_err(|_| ERROR)?;
    file.write_all(&nonce)
        .and_then(|_| file.write_all(&plaintext))
        .map_err(|_| ERROR.into())
}

fn open_chunk_with(
    aead: &LessSafeKey,
    binding: &str,
    nonce: [u8; 12],
    mut bytes: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let size = aead
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(binding),
            &mut bytes,
        )
        .map_err(|_| ERROR)?
        .len();
    bytes.truncate(size);
    Ok(bytes)
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| ERROR.into())
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Manifest {
    plan: Plan,
    checked_at: u64,
    bytes: u64,
    sizes: BTreeMap<Uuid, u64>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AlbumView {
    id: Uuid,
    name: String,
    bytes: u64,
    expires_at: u64,
    items: Vec<ItemView>,
}

#[derive(Clone, Serialize)]
struct ItemView {
    id: Uuid,
    name: String,
    mime: String,
}

fn now() -> Result<u64, String> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ERROR)?
        .as_secs())
}

impl Manifest {
    fn valid_at(&self, timestamp: u64) -> bool {
        timestamp >= self.checked_at && timestamp < self.checked_at.saturating_add(GRACE_SECONDS)
    }

    fn view(self) -> AlbumView {
        AlbumView {
            id: self.plan.id,
            name: self.plan.name,
            bytes: self.bytes,
            expires_at: self.checked_at.saturating_add(GRACE_SECONDS),
            items: self
                .plan
                .items
                .into_iter()
                .map(|item| ItemView {
                    id: item.id,
                    name: item.name,
                    mime: item.mime,
                })
                .collect(),
        }
    }
}

fn directory_exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            runtime_store::private_directory(path)?;
            Ok(true)
        }
        _ => Err(ERROR.into()),
    }
}

fn remove_directory(path: &Path) -> Result<(), String> {
    if directory_exists(path)? {
        fs::remove_dir_all(path).map_err(|_| ERROR)?;
    }
    Ok(())
}

fn stored_bytes(root: &Path) -> Result<u64, String> {
    if !directory_exists(root)? {
        return Ok(0);
    }
    let mut bytes = 0u64;
    // Count abandoned staging data too, even for an inactive library we cannot decrypt.
    for album in fs::read_dir(root).map_err(|_| ERROR)? {
        let path = album.map_err(|_| ERROR)?.path();
        if !directory_exists(&path)? {
            return Err(ERROR.into());
        }
        for entry in fs::read_dir(path).map_err(|_| ERROR)? {
            let metadata =
                fs::symlink_metadata(entry.map_err(|_| ERROR)?.path()).map_err(|_| ERROR)?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err(ERROR.into());
            }
            bytes = bytes.checked_add(metadata.len()).ok_or(ERROR)?;
        }
    }
    Ok(bytes)
}

impl Cache {
    fn new(base: PathBuf, root: PathBuf, key: Credential) -> Result<Self, String> {
        let aead = Arc::new(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &key.key).map_err(|_| ERROR)?,
        ));
        Ok(Self {
            base,
            root,
            key,
            aead,
        })
    }

    pub fn open(
        base: &Path,
        saved: &SavedConnection,
        create: bool,
    ) -> Result<Option<Self>, String> {
        let binding = scope(saved)?;
        let (root, account) = Self::location(base, saved);
        let mut key = credentials::load::<Credential>(&account)?;
        if key.as_ref().is_some_and(|key| key.scope != binding) {
            return Err("offline_album_other_library".into());
        }
        if let Some(legacy) =
            credentials::load::<Credential>(LEGACY_KEY)?.filter(|legacy| legacy.scope == binding)
        {
            let old = base.join(LEGACY_ROOT);
            if directory_exists(&old)? {
                if directory_exists(&root)? || key.as_ref().is_some_and(|key| key.key != legacy.key)
                {
                    return Err(ERROR.into());
                }
                if key.is_none() {
                    credentials::save(&account, &legacy)?;
                    key = Some(legacy);
                }
                runtime_store::private_directory(root.parent().ok_or(ERROR)?)?;
                fs::rename(old, &root).map_err(|_| ERROR)?;
            }
            credentials::delete(LEGACY_KEY)?;
        }
        let key = match key {
            Some(key) => key,
            None if create => {
                // Never reuse orphaned ciphertext after its secure key has been discarded.
                remove_directory(&root)?;
                let mut key = Credential {
                    scope: binding,
                    key: [0; 32],
                };
                rand::rngs::OsRng.fill_bytes(&mut key.key);
                credentials::save(&account, &key)?;
                key
            }
            None => return Ok(None),
        };
        runtime_store::private_directory(root.parent().ok_or(ERROR)?)?;
        runtime_store::private_directory(&root)?;
        let cache = Self::new(base.to_path_buf(), root, key)?;
        cache.clean_stages()?;
        Ok(Some(cache))
    }

    fn location(base: &Path, saved: &SavedConnection) -> (PathBuf, String) {
        let id = crate::connection::photo_session_scope(saved);
        Self::scoped_location(base, &id)
    }

    fn scoped_location(base: &Path, id: &str) -> (PathBuf, String) {
        (
            base.join(SCOPED_ROOT).join(id),
            format!("offline-albums-key-{id}"),
        )
    }

    pub fn purge(base: &Path, saved: &SavedConnection) -> Result<(), String> {
        Self::purge_scope(base, &CleanupScope::from_saved(saved)?)
    }

    pub fn purge_scope(base: &Path, binding: &CleanupScope) -> Result<(), String> {
        if !crate::native_runtime::digest_valid(binding.id(), 64) {
            return Err(ERROR.into());
        }
        let (root, account) = Self::scoped_location(base, binding.id());
        let deleted = credentials::delete(&account);
        let removed = remove_directory(&root);
        let legacy = credentials::load::<Credential>(LEGACY_KEY)?
            .filter(|legacy| legacy.scope == binding.legacy);
        if legacy.is_some() {
            remove_directory(&base.join(LEGACY_ROOT))?;
            credentials::delete(LEGACY_KEY)?;
        }
        deleted.and(removed)
    }

    fn clean_stages(&self) -> Result<(), String> {
        for entry in fs::read_dir(&self.root).map_err(|_| ERROR)? {
            let entry = entry.map_err(|_| ERROR)?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name
                .strip_prefix(".stage-")
                .is_some_and(|value| Uuid::parse_str(value).is_ok())
            {
                runtime_store::private_directory(&entry.path())?;
                fs::remove_dir_all(entry.path()).map_err(|_| ERROR)?;
            }
        }
        Ok(())
    }

    fn album_ids(&self) -> Result<Vec<Uuid>, String> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|_| ERROR)? {
            let entry = entry.map_err(|_| ERROR)?;
            let name = entry.file_name();
            let id = name
                .to_str()
                .and_then(|value| Uuid::parse_str(value).ok())
                .ok_or(ERROR)?;
            if name != id.to_string().as_str() || ids.len() >= MAX_ALBUMS {
                return Err(ERROR.into());
            }
            ids.push(id);
        }
        ids.sort_unstable();
        Ok(ids)
    }

    fn directory(&self, id: Uuid) -> PathBuf {
        self.root.join(id.to_string())
    }

    pub fn remove(&self, id: Uuid) -> Result<(), String> {
        let path = self.directory(id);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                runtime_store::private_directory(&path)?;
                fs::remove_dir_all(path).map_err(|_| ERROR.into())
            }
            _ => Err(ERROR.into()),
        }
    }

    fn manifest(&self, id: Uuid) -> Result<Manifest, String> {
        self.read_manifest(id).map_err(|error| error.into_code())
    }

    fn read_manifest(&self, id: Uuid) -> Result<Manifest, ManifestError> {
        let dir = self.directory(id);
        crate::native_runtime::absolute_directory(&dir).map_err(ManifestError::Operational)?;
        let contents =
            self.read_classified(&dir.join("album"), &format!("manifest:{id}"), MAX_MANIFEST)?;
        let manifest: Manifest =
            serde_json::from_slice(&contents).map_err(|_| ManifestError::Corrupt)?;
        if manifest.plan.id != id
            || manifest.bytes > CAP
            || manifest.plan.items.is_empty()
            || manifest.plan.items.len() > remote::MAX_ITEMS
            || manifest.sizes.len() != manifest.plan.items.len()
            || manifest.plan.items.iter().any(|item| {
                manifest
                    .sizes
                    .get(&item.id)
                    .is_none_or(|size| *size == 0 || *size > CAP)
            })
            || manifest.sizes.values().sum::<u64>() != manifest.bytes
        {
            return Err(ManifestError::Corrupt);
        }
        Ok(manifest)
    }

    fn write_manifest_with(
        aead: &LessSafeKey,
        path: &Path,
        manifest: &Manifest,
    ) -> Result<(), String> {
        let id = manifest.plan.id;
        let bytes = serde_json::to_vec(manifest).map_err(|_| ERROR)?;
        if bytes.len() as u64 > MAX_MANIFEST {
            return Err(ERROR.into());
        }
        let file = path.join(format!(".manifest-{}", Uuid::new_v4()));
        let result = (|| {
            let mut handle = Self::create_file(&file)?;
            seal_with(aead, &mut handle, &format!("manifest:{id}"), bytes)?;
            handle.sync_all().map_err(|_| ERROR)?;
            drop(handle);
            fs::rename(&file, path.join("album")).map_err(|_| ERROR)?;
            sync_directory(path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(file);
        }
        result
    }

    #[cfg(test)]
    fn write(&self, path: &Path, binding: &str, plaintext: Vec<u8>) -> Result<(), String> {
        let mut file = Self::create_file(path)?;
        self.seal(&mut file, binding, plaintext)?;
        file.sync_all().map_err(|_| ERROR.into())
    }

    fn create_file(path: &Path) -> Result<File, String> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path).map_err(|_| ERROR.into())
    }

    #[cfg(test)]
    fn seal(&self, file: &mut File, binding: &str, plaintext: Vec<u8>) -> Result<(), String> {
        seal_with(&self.aead, file, binding, plaintext)
    }

    fn read_classified(
        &self,
        path: &Path,
        binding: &str,
        limit: u64,
    ) -> Result<Vec<u8>, ManifestError> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(ManifestError::Corrupt);
            }
            Err(_) => return Err(ManifestError::Operational(ERROR.into())),
        };
        if metadata.file_type().is_symlink() {
            return Err(ManifestError::Operational(ERROR.into()));
        }
        if !metadata.is_file() || metadata.len() > limit + OVERHEAD {
            return Err(ManifestError::Corrupt);
        }
        let mut file = File::open(path).map_err(|_| ManifestError::Operational(ERROR.into()))?;
        let mut nonce = [0u8; 12];
        match file.read_exact(&mut nonce) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(ManifestError::Corrupt);
            }
            Err(_) => return Err(ManifestError::Operational(ERROR.into())),
        }
        let mut bytes = Vec::with_capacity(metadata.len().saturating_sub(12) as usize);
        file.take(limit + OVERHEAD + 1 - nonce.len() as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| ManifestError::Operational(ERROR.into()))?;
        if bytes.len() as u64 > limit + 16 {
            return Err(ManifestError::Corrupt);
        }
        open_chunk_with(&self.aead, binding, nonce, bytes).map_err(|_| ManifestError::Corrupt)
    }

    #[cfg(test)]
    fn read(&self, path: &Path, binding: &str, limit: u64) -> Result<Vec<u8>, String> {
        self.read_classified(path, binding, limit)
            .map_err(|error| error.into_code())
    }

    fn reap_expired(&self) -> Result<(), String> {
        let current = now()?;
        for id in self.album_ids()? {
            if let Ok(manifest) = self.manifest(id) {
                if !manifest.valid_at(current) {
                    let _ = self.remove(id);
                }
            }
        }
        Ok(())
    }

    fn storage_used(&self) -> Result<u64, String> {
        let mut bytes = stored_bytes(&self.base.join(LEGACY_ROOT))?;
        let parent = self.base.join(SCOPED_ROOT);
        if directory_exists(&parent)? {
            for entry in fs::read_dir(parent).map_err(|_| ERROR)? {
                let entry = entry.map_err(|_| ERROR)?;
                let name = entry.file_name();
                let name = name.to_str().ok_or(ERROR)?;
                if name.len() != 64
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                {
                    return Err(ERROR.into());
                }
                bytes = bytes
                    .checked_add(stored_bytes(&entry.path())?)
                    .ok_or(ERROR)?;
            }
        }
        Ok(bytes)
    }

    fn download_budget(&self, limit: u64) -> Result<u64, String> {
        // One manifest completes the download, and another can refresh its authorization atomically.
        limit
            .checked_sub(self.storage_used()?)
            .and_then(|bytes| bytes.checked_sub(2 * (MAX_MANIFEST + OVERHEAD)))
            .ok_or_else(|| "offline_album_storage_limit".into())
    }

    pub async fn download(
        &self,
        library: &Library<'_>,
        plan: Plan,
        mut progress: impl FnMut(usize, usize),
    ) -> Result<(), String> {
        let destination = self.directory(plan.id);
        if destination.exists() {
            match self.read_manifest(plan.id) {
                Ok(mut manifest) if manifest.plan == plan => {
                    let count = plan.items.len();
                    manifest.checked_at = now()?;
                    let aead = self.aead.clone();
                    tokio::task::spawn_blocking(move || {
                        Self::write_manifest_with(&aead, &destination, &manifest)
                    })
                    .await
                    .map_err(|_| ERROR.to_string())??;
                    progress(count, count);
                    return Ok(());
                }
                Ok(_) | Err(ManifestError::Corrupt) => {
                    self.remove(plan.id)?;
                }
                Err(ManifestError::Operational(error)) => {
                    return Err(error);
                }
            }
        }
        if plan.items.is_empty() {
            return Err("offline_album_no_originals".into());
        }
        self.reap_expired()?;
        if self.album_ids()?.len() >= MAX_ALBUMS {
            return Err("offline_album_storage_limit".into());
        }
        let remaining = Arc::new(AtomicU64::new(self.download_budget(CAP)?));
        let stage = Stage(self.root.join(format!(".stage-{}", Uuid::new_v4())));
        runtime_store::create_private_directory(&stage.0)?;
        let total = plan.items.len();
        progress(0, total);
        let stage_dir = stage.0.clone();
        let aead = self.aead.clone();
        let plan_id = plan.id;
        let mut bytes = 0u64;
        let mut sizes = BTreeMap::new();
        let mut completed = 0usize;
        let mut downloads = stream::iter(plan.items.iter().cloned())
            .map(|item| {
                let stage_dir = stage_dir.clone();
                let aead = aead.clone();
                let remaining = remaining.clone();
                async move {
                    let available = remaining.load(Ordering::Acquire);
                    let item_budget = available
                        .checked_sub(available.div_ceil(CHUNK as u64) * OVERHEAD)
                        .ok_or_else(|| "offline_album_storage_limit".to_string())?;
                    let (tx, mut rx) = tokio::sync::mpsc::channel::<(u64, Vec<u8>)>(2);
                    let path = stage_dir.join(item.id.to_string());
                    let item_id = item.id;
                    let writer = tokio::task::spawn_blocking(move || -> Result<(), String> {
                        let mut file = Cache::create_file(&path)?;
                        while let Some((block, plaintext)) = rx.blocking_recv() {
                            seal_with(
                                &aead,
                                &mut file,
                                &format!("media:{plan_id}:{item_id}:{block}"),
                                plaintext,
                            )?;
                        }
                        file.sync_all().map_err(|_| ERROR.into())
                    });
                    let download_res = library
                        .original_async(&item, item_budget, |block, plaintext| {
                            let disk_bytes = plaintext.len() as u64 + OVERHEAD;
                            let tx = tx.clone();
                            let remaining = remaining.clone();
                            async move {
                                loop {
                                    let cur = remaining.load(Ordering::Acquire);
                                    let Some(next) = cur.checked_sub(disk_bytes) else {
                                        return Err("offline_album_storage_limit".to_string());
                                    };
                                    if remaining
                                        .compare_exchange_weak(
                                            cur,
                                            next,
                                            Ordering::AcqRel,
                                            Ordering::Acquire,
                                        )
                                        .is_ok()
                                    {
                                        break;
                                    }
                                }
                                tx.send((block, plaintext))
                                    .await
                                    .map_err(|_| ERROR.to_string())
                            }
                        })
                        .await;
                    drop(tx);
                    let write_res = writer
                        .await
                        .map_err(|_| ERROR.to_string())
                        .and_then(|res| res);
                    let size = download_res?;
                    write_res?;
                    Ok::<(Uuid, u64), String>((item.id, size))
                }
            })
            .buffer_unordered(4);
        while let Some(result) = downloads.next().await {
            let (item_id, size) = result?;
            bytes += size;
            sizes.insert(item_id, size);
            completed += 1;
            progress(completed, total);
        }
        drop(downloads);
        // Recheck access and the complete membership after the last original was received.
        if library.plan(plan.id).await? != plan {
            return Err("offline_album_access_changed".into());
        }
        let manifest = Manifest {
            plan,
            checked_at: now()?,
            bytes,
            sizes,
        };
        let stage_path = stage.0.clone();
        let root_path = self.root.clone();
        let publish_aead = self.aead.clone();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            Self::write_manifest_with(&publish_aead, &stage_path, &manifest)?;
            fs::rename(&stage_path, destination).map_err(|_| ERROR)?;
            sync_directory(&root_path)
        })
        .await
        .map_err(|_| ERROR.to_string())??;
        progress(total, total);
        Ok(())
    }

    async fn validated(
        &self,
        library: Option<&Library<'_>>,
        mut manifest: Manifest,
    ) -> Result<Option<Manifest>, String> {
        let Some(library) = library else {
            return Ok(manifest.valid_at(now()?).then_some(manifest));
        };
        match library.plan(manifest.plan.id).await {
            Ok(plan) if plan == manifest.plan => {
                let checked = now()?;
                // Limit rewrites without allowing a reconnect to use unverified media.
                if checked.saturating_sub(manifest.checked_at) >= 60 || !manifest.valid_at(checked)
                {
                    manifest.checked_at = checked;
                    let dir = self.directory(manifest.plan.id);
                    let aead = self.aead.clone();
                    manifest = tokio::task::spawn_blocking(move || {
                        Self::write_manifest_with(&aead, &dir, &manifest)?;
                        Ok::<Manifest, String>(manifest)
                    })
                    .await
                    .map_err(|_| ERROR.to_string())??;
                }
                Ok(Some(manifest))
            }
            Ok(_) | Err(remote::Access::Denied) => {
                self.remove(manifest.plan.id)?;
                Ok(None)
            }
            Err(remote::Access::Offline | remote::Access::Elevated) => {
                Ok(manifest.valid_at(now()?).then_some(manifest))
            }
            Err(error) => Err(error.into()),
        }
    }

    pub async fn list(&self, saved: &SavedConnection) -> Result<Vec<AlbumView>, String> {
        let ids = self.album_ids()?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let library = self.connect(saved).await?;
        let mut albums = Vec::new();
        for id in ids {
            let manifest = match self.read_manifest(id) {
                Ok(manifest) => manifest,
                Err(ManifestError::Corrupt) => {
                    let _ = self.remove(id);
                    continue;
                }
                Err(ManifestError::Operational(error)) => return Err(error),
            };
            if let Some(manifest) = self.validated(library.as_ref(), manifest).await? {
                albums.push(manifest.view());
            }
        }
        Ok(albums)
    }

    pub(super) fn has_manifest(&self, album: Uuid) -> bool {
        self.manifest(album).is_ok()
    }

    async fn check_remote_plan(library: &Library<'_>, album: Uuid) -> RemoteCheck {
        match library.plan(album).await {
            Ok(plan) => match now() {
                Ok(verified_at) => RemoteCheck::Verified { plan, verified_at },
                Err(_) => RemoteCheck::StorageUnavailable,
            },
            Err(remote::Access::Offline | remote::Access::Elevated) => RemoteCheck::Offline,
            Err(remote::Access::Denied) => RemoteCheck::AlbumDenied,
            Err(remote::Access::Invalid) => RemoteCheck::Invalid,
        }
    }

    pub async fn check_remote(saved: &SavedConnection, album: Uuid) -> RemoteCheck {
        let library = match Library::connect(saved).await {
            Ok(library) => library,
            Err(remote::Access::Offline | remote::Access::Elevated) => return RemoteCheck::Offline,
            Err(remote::Access::Denied) => return RemoteCheck::SessionDenied,
            Err(remote::Access::Invalid) => return RemoteCheck::Invalid,
        };
        Self::check_remote_plan(&library, album).await
    }

    pub async fn apply_authorization(
        &self,
        album: Uuid,
        item: Uuid,
        check: RemoteCheck,
    ) -> Result<Authorized, String> {
        let manifest = match check {
            RemoteCheck::SessionDenied => {
                for id in self.album_ids()? {
                    self.remove(id)?;
                }
                return Err(remote::Access::Denied.into());
            }
            RemoteCheck::Invalid => return Err(remote::Access::Invalid.into()),
            RemoteCheck::StorageUnavailable => return Err(ERROR.into()),
            RemoteCheck::Offline => {
                let manifest = self.manifest(album)?;
                manifest
                    .valid_at(now()?)
                    .then_some(manifest)
                    .ok_or("offline_album_access_changed")?
            }
            RemoteCheck::AlbumDenied => {
                let _ = self.manifest(album)?;
                self.remove(album)?;
                return Err("offline_album_access_changed".into());
            }
            RemoteCheck::Verified { plan, verified_at } => {
                let mut manifest = self.manifest(album)?;
                if plan != manifest.plan {
                    self.remove(album)?;
                    return Err("offline_album_access_changed".into());
                }
                let checked = manifest.checked_at.max(verified_at);
                // Limit rewrites without allowing a reconnect to use unverified media.
                if checked.saturating_sub(manifest.checked_at) >= 60 || !manifest.valid_at(checked)
                {
                    manifest.checked_at = checked;
                    let dir = self.directory(manifest.plan.id);
                    let aead = self.aead.clone();
                    manifest = tokio::task::spawn_blocking(move || {
                        Self::write_manifest_with(&aead, &dir, &manifest)?;
                        Ok::<Manifest, String>(manifest)
                    })
                    .await
                    .map_err(|_| ERROR.to_string())??;
                }
                manifest
            }
        };
        let media = manifest
            .plan
            .items
            .iter()
            .find(|asset| asset.id == item)
            .ok_or("offline_album_access_changed")?;
        Ok(Authorized {
            size: *manifest.sizes.get(&item).ok_or(ERROR)?,
            mime: media.mime.clone(),
            name: media.name.clone(),
            expires_at: manifest.checked_at.saturating_add(GRACE_SECONDS),
        })
    }

    pub async fn authorize(
        &self,
        saved: &SavedConnection,
        album: Uuid,
        item: Uuid,
    ) -> Result<Authorized, String> {
        let library = self.connect(saved).await?;
        let _ = self.manifest(album)?;
        let check = match library {
            Some(library) => Self::check_remote_plan(&library, album).await,
            None => RemoteCheck::Offline,
        };
        self.apply_authorization(album, item, check).await
    }

    pub fn range(
        &self,
        album: Uuid,
        item: Uuid,
        size: u64,
        start: u64,
        end: u64,
    ) -> Result<Vec<u8>, String> {
        if start >= end || end > size || end - start > MAX_RANGE {
            return Err(ERROR.into());
        }
        self.read_span(album, item, size, start, end)
    }

    pub fn read_span(
        &self,
        album: Uuid,
        item: Uuid,
        size: u64,
        start: u64,
        end: u64,
    ) -> Result<Vec<u8>, String> {
        if start >= end || end > size {
            return Err(ERROR.into());
        }
        let dir = self.directory(album);
        crate::native_runtime::absolute_directory(&dir)?;
        let path = dir.join(item.to_string());
        let metadata = fs::symlink_metadata(&path).map_err(|_| ERROR)?;
        let chunk = CHUNK as u64;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() != size + size.div_ceil(chunk) * OVERHEAD
        {
            return Err(ERROR.into());
        }
        let mut file = File::open(path).map_err(|_| ERROR)?;
        let first = start / chunk;
        let last = (end - 1) / chunk;
        file.seek(SeekFrom::Start(first * (chunk + OVERHEAD)))
            .map_err(|_| ERROR)?;
        if first == last {
            let offset = first * chunk;
            let chunk_plain_len = (size - offset).min(chunk) as usize;
            let mut nonce = [0u8; 12];
            let mut bytes = vec![0u8; chunk_plain_len + 16];
            file.read_exact(&mut nonce)
                .and_then(|_| file.read_exact(&mut bytes))
                .map_err(|_| ERROR)?;
            let mut plaintext = open_chunk_with(
                &self.aead,
                &format!("media:{album}:{item}:{first}"),
                nonce,
                bytes,
            )?;
            let lo = start.saturating_sub(offset) as usize;
            let hi = (end - offset).min(plaintext.len() as u64) as usize;
            if lo == 0 && hi == plaintext.len() {
                return Ok(plaintext);
            }
            if lo == 0 {
                plaintext.truncate(hi);
                return Ok(plaintext);
            }
            return Ok(plaintext[lo..hi].to_vec());
        }
        let mut result = Vec::with_capacity((end - start) as usize);
        let mut buf = Vec::with_capacity(CHUNK + 16);
        for block in first..=last {
            let offset = block * chunk;
            let cipher_len = ((size - offset).min(chunk) + 16) as usize;
            let mut nonce = [0u8; 12];
            buf.resize(cipher_len, 0);
            file.read_exact(&mut nonce)
                .and_then(|_| file.read_exact(&mut buf))
                .map_err(|_| ERROR)?;
            let plain_len = self
                .aead
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(format!("media:{album}:{item}:{block}")),
                    &mut buf,
                )
                .map_err(|_| ERROR)?
                .len();
            let lo = start.saturating_sub(offset) as usize;
            let hi = (end - offset).min(plain_len as u64) as usize;
            result.extend_from_slice(&buf[lo..hi]);
        }
        Ok(result)
    }

    pub fn save(
        &self,
        album: Uuid,
        item: Uuid,
        access: &Authorized,
        path: &Path,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<(), String> {
        let save_error = |error| match error {
            "media_copy_destination_exists" => "offline_album_save_exists",
            "media_copy_destination_unsupported" => "offline_album_save_unsupported",
            _ => "offline_album_save_failed",
        };
        let mut output = crate::media_copy::start_export(path).map_err(save_error)?;
        let file = output.file.as_mut().ok_or("offline_album_save_failed")?;
        let mut offset = 0;
        while offset < access.size {
            if cancelled() || !access.current() {
                return Err("offline_album_cancelled".into());
            }
            let end = (offset + MAX_RANGE).min(access.size);
            let bytes = self.range(album, item, access.size, offset, end)?;
            file.write_all(&bytes)
                .map_err(|_| "offline_album_save_failed")?;
            offset = end;
        }
        file.sync_all().map_err(|_| "offline_album_save_failed")?;
        let stamp =
            crate::copy_source::opened_stamp(file).map_err(|_| "offline_album_save_failed")?;
        if cancelled() || !access.current() {
            return Err("offline_album_cancelled".into());
        }
        output
            .publish(&stamp)
            .map(|_| ())
            .map_err(|error| save_error(error).into())
    }

    async fn connect<'a>(&self, saved: &'a SavedConnection) -> Result<Option<Library<'a>>, String> {
        match Library::connect(saved).await {
            Ok(library) => Ok(Some(library)),
            Err(remote::Access::Offline | remote::Access::Elevated) => Ok(None),
            Err(remote::Access::Denied) => {
                for id in self.album_ids()? {
                    self.remove(id)?;
                }
                Err(remote::Access::Denied.into())
            }
            Err(error) => Err(error.into()),
        }
    }
    #[cfg(test)]
    pub(super) fn new_for_test(base: &Path, saved: &SavedConnection) -> Self {
        let (root, _) = Self::location(base, saved);
        runtime_store::private_directory(root.parent().unwrap()).unwrap();
        runtime_store::private_directory(&root).unwrap();
        Self::new(
            base.to_path_buf(),
            root,
            Credential {
                scope: scope(saved).unwrap(),
                key: [71; 32],
            },
        )
        .unwrap()
    }

    #[cfg(test)]
    pub(super) fn cached_album_ids(&self) -> Vec<Uuid> {
        self.album_ids().unwrap()
    }
}

pub(super) enum RemoteCheck {
    Verified { plan: Plan, verified_at: u64 },
    Offline,
    AlbumDenied,
    SessionDenied,
    Invalid,
    StorageUnavailable,
}

#[derive(Clone)]
pub(super) struct Authorized {
    pub size: u64,
    pub mime: String,
    pub name: String,
    pub expires_at: u64,
}
impl Authorized {
    pub fn current(&self) -> bool {
        now().is_ok_and(|now| {
            now < self.expires_at && now >= self.expires_at.saturating_sub(GRACE_SECONDS)
        })
    }
}

struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::{
        net::TcpListener,
        sync::{
            atomic::{AtomicU8, Ordering},
            Arc,
        },
        thread::JoinHandle,
    };

    struct Fixture {
        base: PathBuf,
        saved: SavedConnection,
        album: Uuid,
        item: Uuid,
        mode: Arc<AtomicU8>,
        requests: Arc<std::sync::Mutex<Vec<String>>>,
        server: Option<JoinHandle<()>>,
    }
    impl Fixture {
        fn new() -> Self {
            let base = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("frameleaf-offline-{}", Uuid::new_v4()));
            runtime_store::create_private_directory(&base).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let saved = SavedConnection {
                server: format!("http://{}/", listener.local_addr().unwrap()),
                server_id: "fixture-library".into(),
                account_id: Uuid::new_v4().to_string(),
                name: "Fixture".into(),
                token: "synthetic".into(),
                device_name: "Fixture".into(),
                mode: "client-worker".into(),
                device_id: None,
                network: None,
                signed_in_at: None,
            };
            let album = Uuid::new_v4();
            let item = Uuid::new_v4();
            let owner = saved.account_id.clone();
            let mode = Arc::new(AtomicU8::new(0));
            let server_mode = mode.clone();
            let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            let server_requests = requests.clone();
            listener.set_nonblocking(true).unwrap();
            let server = std::thread::spawn(move || {
                while server_mode.load(Ordering::SeqCst) != 255 {
                    let (mut socket, _) = match listener.accept() {
                        Ok(value) => value,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                            continue;
                        }
                        Err(error) => panic!("{error}"),
                    };
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                        .unwrap();
                    let mut request = [0u8; 4096];
                    let mut size = 0;
                    while size < request.len() && !request[..size].ends_with(b"\r\n\r\n") {
                        let Ok(bytes) = socket.read(&mut request[size..]) else {
                            break;
                        };
                        if bytes == 0 {
                            break;
                        }
                        size += bytes;
                    }
                    if size == 0 {
                        continue;
                    }
                    let request = String::from_utf8_lossy(&request[..size]);
                    assert!(request
                        .to_ascii_lowercase()
                        .contains("authorization: bearer synthetic"));
                    let path = request.split_whitespace().nth(1).unwrap();
                    server_requests.lock().unwrap().push(path.to_owned());
                    let state = server_mode.load(Ordering::SeqCst);
                    let mut status = 200;
                    let body = match path {
                        "/api/desktop/offline-grant" => {
                            status = 404;
                            Vec::new()
                        }
                        "/api/auth/status" => {
                            serde_json::json!({"isElevated": state == 7})
                                .to_string()
                                .into_bytes()
                        }
                        "/api/users/me" if state == 6 => {
                            status = 401;
                            Vec::new()
                        }
                        "/api/users/me" => serde_json::json!({"id":owner}).to_string().into_bytes(),
                        "/api/desktop/capabilities" if matches!(state, 3 | 4) => {
                            status = if state == 3 { 401 } else { 503 };
                            Vec::new()
                        }
                        "/api/desktop/capabilities" => serde_json::json!({
                            "protocolVersion":1,"serverId":"fixture-library",
                            "features":{"enrollment":false,"worker":false,"sources":false,"nativeHost":false}
                        }).to_string().into_bytes(),
                        path if state == 5 && path == format!("/api/albums/{album}") => {
                            status = 503;
                            Vec::new()
                        }
                        path if path == format!("/api/albums/{album}") => serde_json::json!({
                            "id":album,"albumName":"Trip","kind":"album","isLocked":state == 2,
                            "albumUsers":[{"user":{"id":owner},"role":"owner"}]
                        }).to_string().into_bytes(),
                        path if path.starts_with(&format!("/api/albums/{album}/items")) => serde_json::json!({
                            "items":[{"kind":"asset","asset":{"id":item,"ownerId":owner,"type":"VIDEO",
                                "originalFileName":"original.mp4","originalMimeType":"video/mp4",
                                "visibility":"timeline","isTrashed":false,
                                "checksum":STANDARD.encode(Sha256::digest(b"original"))}}],
                            "nextCursor":null
                        }).to_string().into_bytes(),
                        path if path == format!("/api/assets/{item}/original?edited=false") => {
                            if state == 1 { b"altered!".to_vec() } else { b"original".to_vec() }
                        }
                        _ => { status = 403; Vec::new() }
                    };
                    let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = socket
                        .write_all(response.as_bytes())
                        .and_then(|_| socket.write_all(&body));
                }
            });
            Self {
                base,
                saved,
                album,
                item,
                mode,
                requests,
                server: Some(server),
            }
        }
        fn cache(&self) -> Cache {
            let (root, _) = Cache::location(&self.base, &self.saved);
            runtime_store::private_directory(root.parent().unwrap()).unwrap();
            runtime_store::private_directory(&root).unwrap();
            Cache::new(
                self.base.clone(),
                root,
                Credential {
                    scope: scope(&self.saved).unwrap(),
                    key: [71; 32],
                },
            )
            .unwrap()
        }
        fn stop(&mut self) {
            self.mode.store(255, Ordering::SeqCst);
            if let Some(thread) = self.server.take() {
                let joined = thread.join();
                if !std::thread::panicking() {
                    joined.unwrap();
                }
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.stop();
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn quota_counts_inactive_sessions_and_staging_bytes_without_opening_their_keys() {
        let fixture = Fixture::new();
        let active = fixture.cache();
        let mut parked = fixture.saved.clone();
        parked.account_id = Uuid::new_v4().to_string();
        let (inactive, _) = Cache::location(&fixture.base, &parked);
        assert_ne!(active.root, inactive);
        runtime_store::private_directory(&inactive).unwrap();

        let album = active.directory(fixture.album);
        runtime_store::private_directory(&album).unwrap();
        fs::write(album.join("album"), [0u8; 12]).unwrap();
        let abandoned = inactive.join(format!(".stage-{}", Uuid::new_v4()));
        runtime_store::private_directory(&abandoned).unwrap();
        fs::write(abandoned.join(fixture.item.to_string()), [0u8; 40]).unwrap();

        let legacy = fixture.base.join(LEGACY_ROOT);
        runtime_store::private_directory(&legacy).unwrap();
        let old = legacy.join(fixture.album.to_string());
        runtime_store::private_directory(&old).unwrap();
        fs::write(old.join("album"), [0u8; 15]).unwrap();

        assert_eq!(active.storage_used().unwrap(), 67);
        let limit = 2 * (MAX_MANIFEST + OVERHEAD) + 60;
        assert_eq!(
            active.download_budget(limit).unwrap_err(),
            "offline_album_storage_limit"
        );
        remove_directory(&inactive).unwrap();
        assert_eq!(active.download_budget(limit).unwrap(), 33);
        assert!(album.is_dir());
        assert!(old.is_dir());
    }

    #[test]
    #[ignore = "uses a process-local synthetic Keychain; run alone"]
    fn legacy_migration_and_removal_keep_other_approved_offline_scopes() {
        crate::ml_transport::native_nas_tests::install_test_keyring();
        let fixture = Fixture::new();
        let saved = &fixture.saved;
        let legacy = fixture.base.join(LEGACY_ROOT);
        runtime_store::private_directory(&legacy).unwrap();
        let legacy_key = Credential {
            scope: scope(saved).unwrap(),
            key: [87; 32],
        };
        credentials::save(LEGACY_KEY, &legacy_key).unwrap();
        let (_, scoped_account) = Cache::location(&fixture.base, saved);
        // Resume after interruption between writing the scoped key and renaming the directory.
        credentials::save(&scoped_account, &legacy_key).unwrap();
        let old = Cache::new(fixture.base.clone(), legacy.clone(), legacy_key).unwrap();
        let album = old.directory(fixture.album);
        runtime_store::private_directory(&album).unwrap();
        old.write(
            &album.join("album"),
            "test-binding",
            b"approved-original".to_vec(),
        )
        .unwrap();

        let mut other = saved.clone();
        other.account_id = Uuid::new_v4().to_string();
        let other_cache = Cache::open(&fixture.base, &other, true).unwrap().unwrap();
        let other_album = other_cache.directory(fixture.album);
        runtime_store::private_directory(&other_album).unwrap();
        other_cache
            .write(
                &other_album.join("album"),
                "test-binding",
                b"other-original".to_vec(),
            )
            .unwrap();
        assert!(legacy.is_dir());

        let restored = Cache::open(&fixture.base, saved, false).unwrap().unwrap();
        assert!(!legacy.exists());
        assert!(credentials::load::<Credential>(LEGACY_KEY)
            .unwrap()
            .is_none());
        assert_eq!(
            restored
                .read(
                    &restored.directory(fixture.album).join("album"),
                    "test-binding",
                    64
                )
                .unwrap(),
            b"approved-original"
        );

        let removed = CleanupScope::from_saved(saved).unwrap();
        Cache::purge_scope(&fixture.base, &removed).unwrap();
        assert!(Cache::open(&fixture.base, saved, false).unwrap().is_none());
        let parked = Cache::open(&fixture.base, &other, false).unwrap().unwrap();
        assert_eq!(
            parked
                .read(&other_album.join("album"), "test-binding", 64)
                .unwrap(),
            b"other-original"
        );
        Cache::purge(&fixture.base, &other).unwrap();
    }

    #[tokio::test]
    async fn capabilities_failure_does_not_purge_the_verified_cache() {
        let fixture = Fixture::new();
        let cache = fixture.cache();
        let library = Library::connect(&fixture.saved).await.ok().unwrap();
        let plan = library.plan(fixture.album).await.ok().unwrap();
        cache.download(&library, plan, |_, _| {}).await.unwrap();
        fixture.mode.store(3, Ordering::SeqCst);
        assert!(cache.list(&fixture.saved).await.is_err());
        assert_eq!(cache.album_ids().unwrap(), vec![fixture.album]);
        fixture.mode.store(4, Ordering::SeqCst);
        assert_eq!(cache.list(&fixture.saved).await.unwrap().len(), 1);
        fixture.mode.store(5, Ordering::SeqCst);
        let original = cache
            .authorize(&fixture.saved, fixture.album, fixture.item)
            .await
            .unwrap();
        assert!(original.current());
    }

    #[tokio::test]
    async fn verified_originals_survive_restart_offline_and_partial_downloads_never_publish() {
        let fixture = Fixture::new();
        let cache = fixture.cache();
        let library = Library::connect(&fixture.saved).await.ok().unwrap();
        let plan = library.plan(fixture.album).await.ok().unwrap();
        assert_eq!(
            library
                .original(&plan.items[0], 4, |_, _| panic!(
                    "oversize original reached writer"
                ))
                .await
                .unwrap_err(),
            "offline_album_storage_limit",
        );
        fixture.mode.store(1, Ordering::SeqCst);
        assert_eq!(
            cache
                .download(&library, plan.clone(), |_, _| {})
                .await
                .unwrap_err(),
            "offline_album_original_changed"
        );
        assert!(cache.album_ids().unwrap().is_empty());
        assert_eq!(fs::read_dir(&cache.root).unwrap().count(), 0);
        fixture.mode.store(0, Ordering::SeqCst);
        cache.download(&library, plan, |_, _| {}).await.unwrap();
        assert_ne!(
            fs::read(
                cache
                    .directory(fixture.album)
                    .join(fixture.item.to_string())
            )
            .unwrap(),
            b"original"
        );
        drop(cache);
        // Keep the port reserved so another parallel test cannot answer for this Library.
        fixture.mode.store(4, Ordering::SeqCst);
        let restored = fixture.cache();
        let access = restored
            .authorize(&fixture.saved, fixture.album, fixture.item)
            .await
            .unwrap();
        assert!(access.current());
        assert_eq!(
            restored
                .range(fixture.album, fixture.item, access.size, 0, 8)
                .unwrap(),
            b"original"
        );
        let destination = fixture.base.join("saved.mp4");
        let mut checks = 0;
        assert_eq!(
            restored
                .save(fixture.album, fixture.item, &access, &destination, || {
                    checks += 1;
                    checks > 1
                })
                .unwrap_err(),
            "offline_album_cancelled"
        );
        assert!(!destination.exists());
        assert!(!fs::read_dir(&fixture.base).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".frameleaf-original")
        }));
        restored
            .save(fixture.album, fixture.item, &access, &destination, || false)
            .unwrap();
        assert_eq!(fs::read(&destination).unwrap(), b"original");
        assert_eq!(
            restored
                .save(fixture.album, fixture.item, &access, &destination, || false)
                .unwrap_err(),
            "offline_album_save_exists"
        );
        let other = Uuid::new_v4();
        assert!(restored
            .range(fixture.album, other, access.size, 0, 8)
            .is_err());
    }

    #[tokio::test]
    async fn observed_locked_album_revokes_cached_bytes_before_replay() {
        let fixture = Fixture::new();
        let cache = fixture.cache();
        let library = Library::connect(&fixture.saved).await.ok().unwrap();
        let plan = library.plan(fixture.album).await.ok().unwrap();
        cache.download(&library, plan, |_, _| {}).await.unwrap();
        fixture.mode.store(2, Ordering::SeqCst);
        assert!(cache
            .authorize(&fixture.saved, fixture.album, fixture.item)
            .await
            .is_err());
        assert!(cache.album_ids().unwrap().is_empty());
        assert!(cache.range(fixture.album, fixture.item, 8, 0, 8).is_err());
    }

    #[test]
    fn chunk_authentication_binds_large_original_ranges_and_refuses_tampering() {
        let fixture = Fixture::new();
        let cache = fixture.cache();
        let dir = cache.directory(fixture.album);
        runtime_store::create_private_directory(&dir).unwrap();
        let path = dir.join(fixture.item.to_string());
        let mut file = Cache::create_file(&path).unwrap();
        let size = 80 * 1024 * 1024 + 73;
        for block in 0..(size as u64).div_ceil(CHUNK as u64) {
            let remaining = size - block as usize * CHUNK;
            cache
                .seal(
                    &mut file,
                    &format!("media:{}:{}:{block}", fixture.album, fixture.item),
                    vec![block as u8; remaining.min(CHUNK)],
                )
                .unwrap();
        }
        file.sync_all().unwrap();
        drop(file);
        assert_eq!(
            cache
                .range(
                    fixture.album,
                    fixture.item,
                    size as u64,
                    CHUNK as u64 - 2,
                    CHUNK as u64 + 2
                )
                .unwrap(),
            [0, 0, 1, 1]
        );
        assert_eq!(
            cache
                .range(
                    fixture.album,
                    fixture.item,
                    size as u64,
                    size as u64 - 5,
                    size as u64
                )
                .unwrap(),
            [80; 5]
        );
        assert!(cache
            .range(fixture.album, fixture.item, size as u64, 0, MAX_RANGE + 1)
            .is_err());
        let mut overwrite = OpenOptions::new().write(true).open(&path).unwrap();
        overwrite.seek(SeekFrom::Start(40)).unwrap();
        overwrite.write_all(b"tampered").unwrap();
        drop(overwrite);
        assert!(cache
            .range(fixture.album, fixture.item, size as u64, 0, 64)
            .is_err());
        let plan = Plan {
            id: fixture.album,
            name: "Trip".into(),
            items: vec![],
        };
        let manifest = Manifest {
            plan,
            checked_at: 100,
            bytes: 0,
            sizes: BTreeMap::new(),
        };
        assert!(manifest.valid_at(100));
        assert!(!manifest.valid_at(99));
        assert!(!manifest.valid_at(100 + GRACE_SECONDS));
        let mut other = fixture.saved.clone();
        other.token = "changed".into();
        assert_ne!(scope(&fixture.saved).unwrap(), scope(&other).unwrap());
    }

    #[tokio::test]
    async fn apply_authorization_uses_verified_at_and_never_regresses_checked_at() {
        let fixture = Fixture::new();
        let cache = fixture.cache();
        let library = Library::connect(&fixture.saved).await.ok().unwrap();
        let plan = library.plan(fixture.album).await.ok().unwrap();
        cache
            .download(&library, plan.clone(), |_, _| {})
            .await
            .unwrap();

        let current = now().unwrap();
        let initial_checked = current - 1000;
        let verified_at = current - 300;
        let stale_verified_at = current - 600;

        let mut manifest = cache.manifest(fixture.album).unwrap();
        manifest.checked_at = initial_checked;
        Cache::write_manifest_with(&cache.aead, &cache.directory(fixture.album), &manifest)
            .unwrap();

        // Grace period must start at `verified_at`, not at `now()` when applying the check.
        let access = cache
            .apply_authorization(
                fixture.album,
                fixture.item,
                RemoteCheck::Verified {
                    plan: plan.clone(),
                    verified_at,
                },
            )
            .await
            .unwrap();
        assert_eq!(access.expires_at, verified_at.saturating_add(GRACE_SECONDS));
        assert_eq!(
            cache.manifest(fixture.album).unwrap().checked_at,
            verified_at
        );

        // An older `verified_at` must never regress a newer `manifest.checked_at`.
        let stale = cache
            .apply_authorization(
                fixture.album,
                fixture.item,
                RemoteCheck::Verified {
                    plan,
                    verified_at: stale_verified_at,
                },
            )
            .await
            .unwrap();
        assert_eq!(stale.expires_at, verified_at.saturating_add(GRACE_SECONDS));
        assert_eq!(
            cache.manifest(fixture.album).unwrap().checked_at,
            verified_at
        );
    }

    #[tokio::test]
    async fn authorize_rejects_missing_local_album_before_fetching_plan_while_session_denial_clears_cache(
    ) {
        let fixture = Fixture::new();
        let cache = fixture.cache();
        let library = Library::connect(&fixture.saved).await.ok().unwrap();
        let plan = library.plan(fixture.album).await.ok().unwrap();
        cache.download(&library, plan, |_, _| {}).await.unwrap();
        assert_eq!(cache.album_ids().unwrap(), vec![fixture.album]);

        let missing_album = Uuid::new_v4();
        fixture.requests.lock().unwrap().clear();
        let err = cache
            .authorize(&fixture.saved, missing_album, fixture.item)
            .await
            .err()
            .unwrap();
        assert_eq!(err, "runtime_file_unavailable");
        {
            let seen = fixture.requests.lock().unwrap();
            assert!(seen.iter().any(|p| p == "/api/desktop/capabilities"));
            assert!(seen.iter().any(|p| p == "/api/users/me"));
            assert!(
                !seen.iter().any(|p| p.starts_with("/api/albums/")),
                "must not fetch remote album plan when local manifest is missing: {seen:?}"
            );
        }
        assert_eq!(cache.album_ids().unwrap(), vec![fixture.album]);

        // Session denial must still clear the entire local cache even for a missing album.
        fixture.mode.store(6, Ordering::SeqCst);
        fixture.requests.lock().unwrap().clear();
        let err = cache
            .authorize(&fixture.saved, missing_album, fixture.item)
            .await
            .err()
            .unwrap();
        assert_eq!(err, "offline_album_access_changed");
        assert!(cache.album_ids().unwrap().is_empty());
        assert!(!fixture
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.starts_with("/api/albums/")));
    }

    #[tokio::test]
    async fn elevated_older_server_defers_revalidation_without_purging_cached_album() {
        let fixture = Fixture::new();
        let cache = fixture.cache();
        let library = Library::connect(&fixture.saved).await.ok().unwrap();
        let plan = library.plan(fixture.album).await.ok().unwrap();
        cache.download(&library, plan, |_, _| {}).await.unwrap();

        // Simulate PIN unlock on an older server (no offline grant): new planning is refused,
        // while already-cached albums remain playable within their existing grace window.
        fixture.mode.store(7, Ordering::SeqCst);
        assert!(matches!(
            library.plan(fixture.album).await,
            Err(remote::Access::Elevated)
        ));
        let listed = cache.list(&fixture.saved).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, fixture.album);
        let access = cache
            .authorize(&fixture.saved, fixture.album, fixture.item)
            .await
            .unwrap();
        assert!(access.current());
        assert_eq!(cache.album_ids().unwrap(), vec![fixture.album]);
    }
}
