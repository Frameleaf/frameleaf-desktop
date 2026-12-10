//! Signed releases and atomic activation, fenced by live runtime leases.
use crate::native_runtime::{absolute_directory, NativeSidecar, QualifiedRuntime, VerifiedRuntime};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc},
};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Active {
    manifest_sha256: String,
    epoch: u64,
}
pub struct RuntimeStore {
    root: PathBuf,
    keys: Vec<VerifyingKey>,
    minimum_epoch: u64,
}
pub struct InstalledRuntime {
    runtime: Arc<VerifiedRuntime>,
    lease: Arc<File>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeAttestation {
    #[serde(skip_serializing)]
    manifest_sha256: String,
    manifest_gzip_base64: String,
    signature_base64: String,
}
impl RuntimeAttestation {
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }
}
pub(crate) struct Staging(PathBuf);
impl Staging {
    /// Acquire cleanup ownership only after exclusive creation; admission failures clean up our root.
    pub(crate) fn create(path: PathBuf) -> Result<Self, String> {
        create_private_directory(&path)?;
        let staging = Self(path);
        private_directory(&staging.0)?;
        Ok(staging)
    }
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "runtime_store_read_failed")?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > max {
        return Err("runtime_store_file_invalid".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("runtime_store_file_invalid".into());
        }
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(max + 1).read_to_end(&mut bytes))
        .map_err(|_| "runtime_store_read_failed")?;
    if bytes.len() as u64 > max {
        return Err("runtime_store_file_invalid".into());
    }
    Ok(bytes)
}
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|_| "runtime_store_write_failed")?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "runtime_store_write_failed".into())
}
/// Admit a private data directory; existing Windows permissions are checked, never repaired.
pub(crate) fn private_directory(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::windows_protection::private_directory(path)
    }
    #[cfg(not(windows))]
    {
        absolute_directory(path.parent().ok_or("runtime_store_path_invalid")?)?;
        if !path.exists() {
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            let mut builder = builder;
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(path)
                .map_err(|_| "runtime_store_directory_failed")?;
        }
        absolute_directory(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(path)
                .map_err(|_| "runtime_store_directory_failed")?
                .permissions()
                .mode()
                & 0o077
                != 0
            {
                return Err("runtime_store_directory_not_private".into());
            }
        }
        Ok(())
    }
}
/// Exclusively create private staging; callers retain cleanup ownership and admit it before use.
pub(crate) fn create_private_directory(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::windows_protection::create_private_directory(path)
    }
    #[cfg(not(windows))]
    {
        absolute_directory(path.parent().ok_or("runtime_store_path_invalid")?)?;
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let mut builder = builder;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(path)
            .map_err(|_| "runtime_store_directory_failed".into())
    }
}
impl RuntimeStore {
    /// App-owned trust keys and minimum epoch must never come from a server response or runtime pack.
    pub fn new(root: &Path, keys: Vec<VerifyingKey>, minimum_epoch: u64) -> Result<Self, String> {
        if minimum_epoch == 0 {
            return Err("runtime_epoch_invalid".into());
        }
        private_directory(root)?;
        private_directory(&root.join("releases"))?;
        Ok(Self {
            root: root.into(),
            keys,
            minimum_epoch,
        })
    }
    fn lock(&self, shared: bool) -> Result<Arc<File>, String> {
        absolute_directory(&self.root)?;
        let path = self.root.join("lease.lock");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("runtime_store_lock_invalid".into());
            }
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.custom_flags(0x00200000);
        }
        let file = options
            .open(path)
            .map_err(|_| "runtime_store_lock_failed")?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if file
                .metadata()
                .map_err(|_| "runtime_store_lock_failed")?
                .file_attributes()
                & 0x400
                != 0
            {
                return Err("runtime_store_lock_invalid".into());
            }
        }
        if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        }
        .map_err(|_| "runtime_store_busy")?;
        Ok(Arc::new(file))
    }
    fn active(&self) -> Result<Option<Active>, String> {
        let path = self.root.join("active.json");
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("runtime_store_read_failed".into()),
            Ok(_) => {}
        }
        let active: Active = serde_json::from_slice(&read_bounded(&path, 1024)?)
            .map_err(|_| "runtime_active_invalid")?;
        if active.manifest_sha256.len() != 64
            || !active
                .manifest_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || active.epoch < self.minimum_epoch
        {
            return Err("runtime_active_invalid".into());
        }
        Ok(Some(active))
    }
    fn read_release(&self, id: &str, minimum_epoch: u64) -> Result<VerifiedRuntime, String> {
        let release = self.root.join("releases").join(id);
        absolute_directory(&release)?;
        let raw = read_bounded(&release.join("manifest.json"), 8 * 1024 * 1024)?;
        let signature: [u8; 64] = read_bounded(&release.join("manifest.sig"), 64)?
            .try_into()
            .map_err(|_| "runtime_signature_invalid")?;
        let runtime = VerifiedRuntime::verify(
            &release.join("payload"),
            &raw,
            &signature,
            &self.keys,
            minimum_epoch,
        )?;
        if runtime.manifest_sha256() != id {
            return Err("runtime_release_identity_changed".into());
        }
        Ok(runtime)
    }
    fn read_release_fast(&self, id: &str, minimum_epoch: u64) -> Result<VerifiedRuntime, String> {
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("runtime_release_identity_changed".into());
        }
        let release = self.root.join("releases").join(id);
        let raw = read_bounded(&release.join("manifest.json"), 8 * 1024 * 1024)?;
        let signature: [u8; 64] = read_bounded(&release.join("manifest.sig"), 64)?
            .try_into()
            .map_err(|_| "runtime_signature_invalid")?;
        let runtime = VerifiedRuntime::open_installed(
            &release.join("payload"),
            &raw,
            &signature,
            &self.keys,
            minimum_epoch,
        )?;
        if runtime.manifest_sha256() != id {
            return Err("runtime_release_identity_changed".into());
        }
        runtime.check_files()?;
        Ok(runtime)
    }
    /// Fast production load: validates manifest signature, epoch, and listed file inventory/sizes
    /// without re-hashing every byte in the installed runtime payload.
    pub(crate) fn load_active_fast(&self) -> Result<Option<InstalledRuntime>, String> {
        let lease = self.lock(true)?;
        let Some(active) = self.active()? else {
            return Ok(None);
        };
        let runtime = self.read_release_fast(&active.manifest_sha256, active.epoch)?;
        if runtime.epoch() != active.epoch {
            return Err("runtime_active_epoch_changed".into());
        }
        Ok(Some(InstalledRuntime {
            runtime: Arc::new(runtime),
            lease,
        }))
    }
    /// Return the factory-signed manifest attestation without re-walking payload files.
    pub(crate) fn attestation_fast(
        &self,
        installed: &InstalledRuntime,
    ) -> Result<RuntimeAttestation, String> {
        self.build_attestation(installed, false)
    }
    /// Reverify the leased release before sending its exact factory-signed manifest.
    pub fn attestation(&self, installed: &InstalledRuntime) -> Result<RuntimeAttestation, String> {
        self.build_attestation(installed, true)
    }
    fn build_attestation(
        &self,
        installed: &InstalledRuntime,
        verify_payload: bool,
    ) -> Result<RuntimeAttestation, String> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use flate2::{write::GzEncoder, Compression};
        let id = installed.manifest_sha256();
        if verify_payload {
            self.read_release(id, installed.runtime.epoch())?;
        }
        let release = self.root.join("releases").join(id);
        let raw = read_bounded(&release.join("manifest.json"), 8 * 1024 * 1024)?;
        let signature = read_bounded(&release.join("manifest.sig"), 64)?;
        // Match the bytes read after verification as well as the retained runtime identity.
        use sha2::{Digest, Sha256};
        if format!("{:x}", Sha256::digest(&raw)) != id || signature.len() != 64 {
            return Err("runtime_release_identity_changed".into());
        }
        let signature_array: [u8; 64] = signature
            .as_slice()
            .try_into()
            .map_err(|_| "runtime_signature_invalid")?;
        if !self.keys.iter().any(|key| {
            key.verify_strict(
                &raw,
                &ed25519_dalek::Signature::from_bytes(&signature_array),
            )
            .is_ok()
        }) {
            return Err("runtime_signature_invalid".into());
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&raw)
            .map_err(|_| "runtime_attestation_compression_failed")?;
        let compressed = encoder
            .finish()
            .map_err(|_| "runtime_attestation_compression_failed")?;
        if compressed.len() > 2 * 1024 * 1024 {
            return Err("runtime_attestation_too_large".into());
        }
        Ok(RuntimeAttestation {
            manifest_sha256: id.to_owned(),
            manifest_gzip_base64: STANDARD.encode(compressed),
            signature_base64: STANDARD.encode(signature),
        })
    }
    pub fn load_active(&self) -> Result<Option<InstalledRuntime>, String> {
        let lease = self.lock(true)?;
        let Some(active) = self.active()? else {
            return Ok(None);
        };
        let runtime = self.read_release(&active.manifest_sha256, active.epoch)?;
        if runtime.epoch() != active.epoch {
            return Err("runtime_active_epoch_changed".into());
        }
        Ok(Some(InstalledRuntime {
            runtime: Arc::new(runtime),
            lease,
        }))
    }
    /// Remove releases that can never run again, and staging an interrupted install left behind.
    ///
    /// `expected_active` is the release the caller just qualified with: if the store's pointer is
    /// missing, unreadable or names another release, nothing is removed. `rollback` is the
    /// release the app's own bundle would install; it is kept as well. Epochs never go back, so
    /// every other release is dead weight. The shared lease keeps activation (which needs the
    /// exclusive one) from publishing or staging a release while this runs; a sidecar can only be
    /// running from the active release for the same reason.
    pub fn prune(&self, expected_active: &str, rollback: Option<&str>) -> Result<usize, String> {
        let _lease = self.lock(true)?;
        match self.active()? {
            Some(active) if active.manifest_sha256 == expected_active => {}
            _ => return Ok(0),
        }
        let mut removed = 0;
        let hex = |name: &str| name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit());
        for (directory, stale) in [
            (
                self.root.join("releases"),
                &(|name: &str| hex(name) && name != expected_active && Some(name) != rollback)
                    as &dyn Fn(&str) -> bool,
            ),
            (self.root.clone(), &|name: &str| {
                name.strip_prefix(".staging-")
                    .is_some_and(|id| Uuid::parse_str(id).is_ok())
            }),
        ] {
            absolute_directory(&directory)?;
            for entry in fs::read_dir(&directory).map_err(|_| "runtime_store_read_failed")? {
                let Ok(entry) = entry else { continue };
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if entry.file_type().is_ok_and(|kind| kind.is_dir())
                    && stale(&name)
                    && crate::model_cache::remove_contained(&directory, &name).is_ok()
                {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }
    pub fn install_and_activate(
        &self,
        candidate: &Path,
        raw: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), String> {
        self.install_and_activate_sharing(candidate, raw, signature, None)
    }
    /// The directory of one installed release, for `install_and_activate_sharing`.
    pub fn release_payload(&self, manifest_sha256: &str) -> PathBuf {
        self.root
            .join("releases")
            .join(manifest_sha256)
            .join("payload")
    }
    /// As `install_and_activate`; files identical to those of `share` (an installed release of
    /// the same pack in another store) are linked rather than stored twice.
    pub fn install_and_activate_sharing(
        &self,
        candidate: &Path,
        raw: &[u8],
        signature: &[u8; 64],
        share: Option<&Path>,
    ) -> Result<(), String> {
        let _lock = self.lock(false)?;
        absolute_directory(&self.root.join("releases"))?;
        // ponytail: no runtime history; any signed pack at or above the app's floor installs.
        let minimum = self.minimum_epoch;
        let verified = VerifiedRuntime::verify(candidate, raw, signature, &self.keys, minimum)?;
        let id = verified.manifest_sha256();
        let release = self.root.join("releases").join(id);
        // An installed copy that no longer verifies (a file changed, went missing or was cut
        // short) could never be used or replaced. Under the exclusive lock nothing runs from
        // it: move it aside and stage it again from the bundle just verified.
        // Anything at the path counts, a link that leads nowhere included.
        let occupied = |path: &Path| fs::symlink_metadata(path).is_ok();
        let damaged = occupied(&release) && self.read_release(id, minimum).is_err();
        if damaged {
            let aside = self.root.join(format!(".staging-{}", Uuid::new_v4()));
            fs::rename(&release, &aside).map_err(|_| "runtime_store_activation_failed")?;
            // A link is removed as a link, never followed.
            if fs::remove_dir_all(&aside).is_err() {
                let _ = fs::remove_file(&aside);
            }
        }
        if !occupied(&release) {
            let staging = Staging::create(self.root.join(format!(".staging-{}", Uuid::new_v4())))?;
            private_directory(&staging.0.join("payload"))?;
            // A repair copies every file from the bundle: a file shared with another installed
            // release may be the damaged one.
            let share = if damaged { None } else { share };
            verified.copy_payload(&staging.0.join("payload"), share)?;
            // The one time the installed bytes are read: launches check names and sizes.
            VerifiedRuntime::verify(
                &staging.0.join("payload"),
                raw,
                signature,
                &self.keys,
                minimum,
            )?
            .check_every_byte()?;
            write_new(&staging.0.join("manifest.json"), raw)?;
            write_new(&staging.0.join("manifest.sig"), signature)?;
            fs::rename(&staging.0, &release).map_err(|_| "runtime_store_activation_failed")?;
        }
        let pointer = Active {
            manifest_sha256: id.into(),
            epoch: verified.epoch(),
        };
        let temporary = self.root.join(format!(".active-{}.json", Uuid::new_v4()));
        write_new(
            &temporary,
            &serde_json::to_vec(&pointer).map_err(|_| "runtime_active_invalid")?,
        )?;
        if fs::rename(&temporary, self.root.join("active.json")).is_err() {
            let _ = fs::remove_file(temporary);
            return Err("runtime_store_activation_failed".into());
        }
        #[cfg(unix)]
        File::open(&self.root)
            .and_then(|root| root.sync_all())
            .map_err(|_| "runtime_store_activation_sync_failed")?;
        Ok(())
    }
}
/// FL-1760: a release's FFmpeg.
pub(crate) struct InstalledFfmpeg {
    ffmpeg: crate::native_runtime::PackFfmpeg,
}
impl InstalledFfmpeg {
    /// The program, read again against the signed list.
    pub(crate) fn check(&self) -> Result<PathBuf, String> {
        self.ffmpeg.check()
    }
}
impl InstalledRuntime {
    pub fn source_revision(&self) -> &str {
        self.runtime.source_revision()
    }
    pub(crate) fn supports_direct_mode(&self) -> bool {
        self.runtime.supports_direct_mode()
    }
    pub fn manifest_sha256(&self) -> &str {
        self.runtime.manifest_sha256()
    }
    pub fn epoch(&self) -> u64 {
        self.runtime.epoch()
    }
    pub fn provider(&self) -> &str {
        self.runtime.provider()
    }
    /// FL-1760: this release's FFmpeg, if it has one, holding the release in place.
    pub(crate) fn ffmpeg(&self) -> Option<InstalledFfmpeg> {
        let ffmpeg = self.runtime.ffmpeg()?.holding(self.lease.clone());
        Some(InstalledFfmpeg { ffmpeg })
    }
    pub fn start_sidecar(
        &self,
        cache: &Path,
        private_root: &Path,
        port: u16,
    ) -> Result<NativeSidecar, String> {
        let mut child = self.runtime.start_sidecar(cache, private_root, port)?;
        child.hold_lease(self.lease.clone());
        Ok(child)
    }
    pub fn start_qualified_sidecar(
        &self,
        qualified: &QualifiedRuntime,
        cache: &Path,
        private_root: &Path,
        port: u16,
    ) -> Result<NativeSidecar, String> {
        let mut child =
            self.runtime
                .start_qualified_sidecar(qualified, cache, private_root, port)?;
        child.hold_lease(self.lease.clone());
        Ok(child)
    }
    pub fn start_bound_sidecar(
        &self,
        qualified: &[&QualifiedRuntime],
        cache: &Path,
        private_root: &Path,
        port: u16,
    ) -> Result<NativeSidecar, String> {
        self.start_bound_sidecar_threads(qualified, cache, private_root, port, 1)
    }
    pub(crate) fn start_bound_sidecar_threads(
        &self,
        qualified: &[&QualifiedRuntime],
        cache: &Path,
        private_root: &Path,
        port: u16,
        threads: u32,
    ) -> Result<NativeSidecar, String> {
        let mut child = self.runtime.start_bound_sidecar_threads(
            qualified,
            cache,
            private_root,
            port,
            threads,
        )?;
        child.hold_lease(self.lease.clone());
        Ok(child)
    }
    pub(crate) fn start_direct_sidecar(
        &self,
        specs: &[&[u8]],
        cache: &Path,
        private_root: &Path,
        port: u16,
        threads: u32,
    ) -> Result<NativeSidecar, String> {
        let mut child =
            self.runtime
                .start_direct_sidecar(specs, cache, private_root, port, threads)?;
        child.hold_lease(self.lease.clone());
        Ok(child)
    }
    pub fn qualify(
        &self,
        cache: &Path,
        private_root: &Path,
        spec: &[u8],
        fixture: &[u8],
        cancel: &AtomicBool,
    ) -> Result<QualifiedRuntime, String> {
        self.runtime
            .qualify(cache, private_root, spec, fixture, cancel)
    }
}

#[cfg(test)]
mod private_directory_tests {
    use super::*;

    #[test]
    fn staging_cleanup_never_owns_an_existing_directory() {
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "frameleaf-stage-collision-{}",
                uuid::Uuid::new_v4()
            ));
        private_directory(&root).unwrap();
        let _cleanup = Staging(root.clone());
        let file = root.join("existing");
        fs::write(&file, b"preserve pre-existing bytes").unwrap();
        let stage = Staging::create(root);
        let refused = stage.is_err();
        drop(stage);
        assert_eq!(fs::read(file).unwrap(), b"preserve pre-existing bytes");
        assert!(
            refused,
            "a cleanup guard must never adopt an existing directory"
        );
    }

    #[test]
    fn private_staging_creation_is_exclusive_and_preserves_existing_contents() {
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("frameleaf-private-create-{}", uuid::Uuid::new_v4()));
        assert!(!root.exists());
        let _cleanup = Staging(root.clone());
        create_private_directory(&root).unwrap();
        private_directory(&root).unwrap();
        let file = root.join("existing");
        fs::write(&file, b"retain owned bytes").unwrap();
        assert!(create_private_directory(&root).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"retain owned bytes");
        private_directory(&root).unwrap();
    }
}
