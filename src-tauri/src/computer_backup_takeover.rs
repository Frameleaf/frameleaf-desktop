//! FL-1868: bringing another computer's backups to this one, as approved (the mock on FL-1868). The
//! computer links to Cloud without storage of its own, asks for the older computer's backups (FC-287,
//! FC-288), and once the owner approves on the account site it is that computer in Cloud: its instance id,
//! with the key made here. The older computer's recovery key, or its locked copy in Cloud, then opens the
//! backups, its folders are put back on this computer, and backups carry on in the same repository.
//!
//! How far it got is kept in the settings (`Restoring`), so closing the app loses nothing.

use crate::computer_backup::{self as backup, Asked, Browser, Folder, Restoring, Settings};
use crate::computer_backup_cloud::{Cloud, Link, Machine, Refusal};
use crate::computer_backup_commands::{
    blocking, dates, lock, no_restore, open, run_restore, BackupDate, ComputerBackup, Restored,
};
use frameleaf_backup_core as engine;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use tauri::{State, WebviewWindow};

/// Cloud gives the older computer's access this long to end before anything may be written.
const FENCE_MS: i64 = 15 * 60_000;

fn milliseconds(time: &str) -> Option<i64> {
    let time =
        time::OffsetDateTime::parse(time, &time::format_description::well_known::Rfc3339).ok()?;
    i64::try_from(time.unix_timestamp_nanos() / 1_000_000).ok()
}

/// One step at a time: the page looks for the owner's answer on its own.
pub(crate) fn one_at_a_time() -> MutexGuard<'static, ()> {
    static STEP: Mutex<()> = Mutex::new(());
    STEP.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn change(work: impl FnOnce(&mut Settings)) -> Result<(), String> {
    backup::update_settings(work).map(|_| ())
}

fn restoring() -> Result<Restoring, String> {
    backup::load_settings()
        .restoring
        .ok_or_else(|| "computer_backup_not_restoring".into())
}

fn cloud() -> Result<Cloud, String> {
    Ok(Cloud::new(
        backup::link()?.ok_or("computer_backup_not_connected")?,
    ))
}

/// Cloud no longer knows this link: it was removed there, or its storage was withdrawn.
fn ended(refusal: &Refusal) -> bool {
    matches!(refusal.status, 400 | 401 | 410)
}

/// Whether the instance `cloud` is linked as certainly never stored a backup.
fn empty(cloud: &Cloud) -> Result<bool, Refusal> {
    if !cloud.storage()? {
        return Ok(true);
    }
    let vault = &cloud.link.instance_id;
    let history = cloud.get(&format!("/v2/backup/snapshots?vaultId={vault}&limit=1"))?;
    Ok(history["head"].is_null())
}

/// The first step: `connect` when a new link is needed, else `go`. A computer that has storage of its own
/// can't take over another's, so one that was connected for a backup that never ran connects again.
pub(crate) fn begin() -> Result<&'static str, String> {
    let _step = one_at_a_time();
    let settings = backup::load_settings();
    let taken = |settings: &Settings| {
        settings
            .restoring
            .as_ref()
            .is_some_and(|restoring| restoring.taken.is_some())
    };
    if settings.enabled {
        return Err("machine-has-backups".into());
    }
    let Some(link) = backup::link()? else {
        change(|settings| settings.restoring = None)?;
        return Ok("connect");
    };
    if taken(&settings) {
        return Ok("go");
    }
    let cloud = Cloud::new(link);
    let usable = if settings.restoring.is_some() {
        // The owner may have answered while the app was closed.
        match look() {
            Err(code) if code == crate::computer_backup_cloud::UNREACHABLE => return Err(code),
            _ if taken(&backup::load_settings()) => return Ok("go"),
            _ => cloud.storage(),
        }
    } else {
        cloud.storage()
    };
    match usable {
        Ok(false) => {
            change(|settings| {
                settings.restoring.get_or_insert_with(Restoring::default);
            })?;
            Ok("go")
        }
        Ok(true) => match empty(&cloud) {
            Ok(true) => Ok("connect"),
            Ok(false) => Err("machine-has-backups".into()),
            Err(refusal) => Err(refusal.code()),
        },
        // Removed on the account site: a new link replaces this one once the browser approves it.
        Err(refusal) if ended(&refusal) => {
            change(|settings| settings.restoring = None)?;
            Ok("connect")
        }
        Err(refusal) => Err(refusal.code()),
    }
}

/// The browser approved this computer, to bring another's backups here. A link it had before is undone if
/// it certainly never stored a backup, and left alone otherwise.
pub(crate) fn linked(link: Link) -> Result<(), String> {
    let _step = one_at_a_time();
    let before = backup::link()?.filter(|before| before.instance_id != link.instance_id);
    crate::credentials::save(backup::LINK_CREDENTIAL, &link)?;
    change(|settings| {
        settings.restoring = Some(Restoring::default());
        settings.plan = None;
    })?;
    if let Some(before) = before.map(Cloud::new) {
        if empty(&before).unwrap_or(false) {
            let _ = before.call(reqwest::Method::DELETE, "/v1/instance", None);
        }
    }
    Ok(())
}

/// The account's other computers that have backups. A request this computer already made (its answer was
/// lost) is taken up again.
pub(crate) fn machines() -> Result<Vec<Machine>, String> {
    let _step = one_at_a_time();
    offered()
}

fn offered() -> Result<Vec<Machine>, String> {
    restoring()?;
    let cloud = cloud()?;
    let machines = cloud.machines().map_err(|refusal| refusal.code())?;
    if let Ok(Some(asked)) = cloud.latest_takeover() {
        if asked.status == "pending" {
            let name = machines
                .iter()
                .find(|machine| machine.instance_id == asked.from_instance_id)
                .map_or_else(String::new, |machine| machine.name.clone());
            ask_for(asked.from_instance_id, name, asked.takeover_id)?;
        }
    }
    Ok(machines
        .into_iter()
        .filter(|machine| machine.last_backup_at.is_some())
        .collect())
}

fn ask_for(instance_id: String, name: String, takeover_id: Option<String>) -> Result<(), String> {
    change(|settings| {
        if let Some(restoring) = settings.restoring.as_mut() {
            restoring.ended = None;
            restoring.asked = Some(Asked {
                instance_id,
                name,
                takeover_id,
            });
        }
    })
}

pub(crate) fn ask(instance_id: String) -> Result<(), String> {
    let _step = one_at_a_time();
    let machine = offered()?
        .into_iter()
        .find(|machine| machine.instance_id == instance_id)
        .ok_or("computer_backup_takeover_gone")?;
    if let Some(asked) = restoring()?.asked {
        // One request at a time: a second computer is not asked while the first one's is waiting.
        return if asked.instance_id == instance_id {
            Ok(())
        } else {
            Err("computer_backup_takeover_asked".into())
        };
    }
    let asked = cloud()?.ask_takeover(&instance_id).map_err(|refusal| {
        if refusal.status == 404 {
            "computer_backup_takeover_gone".into()
        } else {
            refusal.code()
        }
    })?;
    ask_for(instance_id, machine.name, asked.takeover_id)
}

/// One look at whether the owner has answered.
pub(crate) fn check() -> Result<(), String> {
    let _step = one_at_a_time();
    look()
}

fn look() -> Result<(), String> {
    let Some(asked) = restoring()?.asked else {
        return Ok(());
    };
    let cloud = cloud()?;
    let Some(answer) = cloud
        .takeover(&asked.instance_id)
        .map_err(|refusal| refusal.code())?
        .filter(|answer| answer.from_instance_id == asked.instance_id)
    else {
        return end("cancelled");
    };
    match answer.status.as_str() {
        "pending" => Ok(()),
        "approved" => {
            // A key made here opens nothing of the older computer's, and what was done here was not its.
            crate::credentials::delete(backup::KEY_CREDENTIAL)?;
            backup::update_state(|state| *state = backup::State::default());
            backup::forget_lost();
            let link = Link {
                instance_id: answer.instance_id.unwrap_or(asked.instance_id),
                ..cloud.link.clone()
            };
            crate::credentials::save(backup::LINK_CREDENTIAL, &link)?;
            let from = answer.writes_from.as_deref().and_then(milliseconds);
            change(|settings| {
                settings.writes_from = Some(from.unwrap_or(backup::now_ms() + FENCE_MS));
                settings.key_saved_at = None;
                settings.locked_copy = false;
                settings.places.clear();
                settings.took_over = true;
                // Nothing of the older computer's is thinned out until the person says so.
                settings.schedule.keep = "forever".into();
                settings.restoring = Some(Restoring {
                    taken: Some(asked.name),
                    ..Restoring::default()
                });
            })
        }
        _ => end(&answer.status),
    }
}

fn end(how: &str) -> Result<(), String> {
    change(|settings| {
        if let Some(restoring) = settings.restoring.as_mut() {
            restoring.asked = None;
            restoring.ended = Some(how.into());
        }
    })
}

/// Goes back to setting up this computer's own backups. A request that waits can't be taken back, only
/// answered on the account site, and what the owner approved stays to be opened.
pub(crate) fn leave() -> Result<(), String> {
    let _step = one_at_a_time();
    change(|settings| {
        if settings
            .restoring
            .as_ref()
            .is_some_and(|restoring| restoring.asked.is_none() && restoring.taken.is_none())
        {
            settings.restoring = None;
        }
    })
}

/// Opens the backups with the older computer's key, and keeps the key here once it has.
fn open_with(key: &[u8; 32]) -> Result<Browser, String> {
    if restoring()?.taken.is_none() {
        return Err("computer_backup_not_restoring".into());
    }
    let link = backup::link()?.ok_or("computer_backup_not_connected")?;
    let browser = match backup::open_browser_with(link, key) {
        Err(code) if code == "computer_backup_nothing_yet" => {
            // It never stored a backup, so there is nothing to open: this computer starts its own.
            change(|settings| settings.restoring = None)?;
            return Err(code);
        }
        opened => opened?,
    };
    let code = engine::recovery_code(key);
    crate::credentials::save(backup::KEY_CREDENTIAL, &backup::SavedKey { code })?;
    let copy = cloud()?.get("/v1/backup/escrow");
    change(|settings| {
        settings.key_saved_at = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .ok();
        settings.locked_copy = copy.is_ok();
        if let Some(restoring) = settings.restoring.as_mut() {
            restoring.opened = true;
        }
    })?;
    Ok(browser)
}

pub(crate) fn open_with_code(code: &str) -> Result<Browser, String> {
    open_with(&engine::parse_recovery_code(code).ok_or("computer_backup_key_wrong")?)
}

pub(crate) fn open_with_copy(passphrase: &str) -> Result<Browser, String> {
    let copy = cloud()?.get("/v1/backup/escrow").map_err(|refusal| {
        if refusal.status == 404 || refusal.code == "escrow-not-allowed" {
            "computer_backup_no_locked_copy".into()
        } else {
            refusal.code()
        }
    })?;
    let copy = serde_json::from_value(copy).map_err(|_| "computer_backup_no_locked_copy")?;
    let key = engine::escrow::unwrap_bucket_key(&copy, passphrase)
        .map_err(|_| "computer_backup_passphrase_wrong")?;
    open_with(&key)
}

/// A folder of the older computer, and where it goes here.
#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Place {
    name: String,
    size: u64,
    files: u64,
    path: Option<String>,
}

/// Where each folder goes: this computer's own of the same name, or where the person said. Never into this
/// computer's photo library.
fn place(name: &str, folders: &[Folder], picked: &HashMap<String, PathBuf>) -> Option<PathBuf> {
    picked.get(name).cloned().or_else(|| {
        folders
            .iter()
            .find(|folder| folder.name == name && !folder.photos)
            .map(|folder| PathBuf::from(&folder.path))
    })
}

pub(crate) fn places(
    browser: &Browser,
    key: &str,
    folders: &[Folder],
    picked: &HashMap<String, PathBuf>,
) -> Result<Vec<Place>, String> {
    Ok(browser
        .list(key, &[])?
        .into_iter()
        .filter(|item| item.folder)
        .map(|item| Place {
            path: place(&item.name, folders, picked)
                .map(|path| path.to_string_lossy().into_owned()),
            size: item.size,
            files: item.files.unwrap_or(0),
            name: item.name,
        })
        .collect())
}

/// The same folder, or one inside the other, however the path is written.
fn overlaps(one: &Path, other: &Path) -> bool {
    let (one, other) = (real(one), real(other));
    one.starts_with(&other) || other.starts_with(&one)
}
fn real(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Whether a folder of the older computer may go there: not into, or above, any other folder here that is
/// backed up or is a photo library.
fn may_go(name: &str, path: &Path, folders: &[Folder], picked: &HashMap<String, PathBuf>) -> bool {
    let library = path.ancestors().any(|at| {
        at.extension()
            .is_some_and(|end| end.eq_ignore_ascii_case("photoslibrary"))
    });
    !library
        && folders
            .iter()
            // Only the same folder here, at the same place, is the one being put back.
            .filter(|folder| {
                folder.photos || folder.name != name || real(path) != real(Path::new(&folder.path))
            })
            .all(|folder| !overlaps(path, Path::new(&folder.path)))
        && picked
            .iter()
            .filter(|(other, _)| *other != name)
            .all(|(_, at)| !overlaps(path, at))
}

/// Puts whole folders back on this computer. Those are backed up from here on, each as soon as it is back,
/// and what an earlier try put back is left.
pub(crate) fn put_back(
    browser: &Browser,
    key: &str,
    names: &[String],
    picked: &HashMap<String, PathBuf>,
    keep_offline_targets: &[PathBuf],
) -> Result<engine::RestoreResult, String> {
    let folders = backup::load_settings().folders;
    let chosen = names
        .iter()
        .map(|name| {
            let path = place(name, &folders, picked).ok_or("computer_backup_place_unknown")?;
            // A place picked earlier is checked again against the folders here now.
            if picked.contains_key(name) && !may_go(name, &path, &folders, picked) {
                return Err("computer_backup_folder_invalid".into());
            }
            if keep_offline_targets
                .iter()
                .any(|target| crate::keep_offline::paths_overlap(target, &path))
            {
                return Err("computer_backup_contains_keep_offline".into());
            }
            Ok(Folder {
                id: uuid::Uuid::new_v4().to_string(),
                name: name.clone(),
                path: path.to_string_lossy().into_owned(),
                on: true,
                photos: false,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut total = engine::RestoreResult::default();
    for folder in chosen {
        let item = vec![folder.name.clone()];
        let here = std::slice::from_ref(&folder);
        total.add(browser.restore(key, &[item], None, &[], here, true)?);
        change(|settings| back_up(&mut settings.folders, folder))?;
    }
    Ok(total)
}

/// `folder` is backed up from here on, under the name its earlier backups have.
fn back_up(folders: &mut Vec<Folder>, folder: Folder) {
    let free = (2..)
        .map(|n| format!("{} {n}", folder.name))
        .find(|free| folders.iter().all(|other| &other.name != free))
        .expect("a free name");
    if let Some(other) = folders.iter_mut().find(|other| other.name == folder.name) {
        if !other.photos && real(Path::new(&other.path)) == real(Path::new(&folder.path)) {
            other.on = true;
            return;
        }
        // This computer's own folder of that name elsewhere (or its photo library, still left out) stays as
        // it was, under another name: putting a folder back never stops backing up one already here.
        other.name = free;
    }
    folders.push(folder);
}

// ---------------------------------------------------------------- what the page asks for

#[tauri::command]
pub async fn computer_backup_takeover_begin(window: WebviewWindow) -> Result<String, String> {
    crate::require_local(&window)?;
    blocking(|| begin().map(String::from)).await
}

#[tauri::command]
pub async fn computer_backup_takeover_machines(
    window: WebviewWindow,
) -> Result<Vec<Machine>, String> {
    crate::require_local(&window)?;
    blocking(machines).await
}

#[tauri::command]
pub async fn computer_backup_takeover_ask(
    window: WebviewWindow,
    instance_id: String,
) -> Result<(), String> {
    crate::require_local(&window)?;
    blocking(move || ask(instance_id)).await
}

#[tauri::command]
pub async fn computer_backup_takeover_check(window: WebviewWindow) -> Result<(), String> {
    crate::require_local(&window)?;
    blocking(check).await
}

/// The account site's page for the request, or the account when its id isn't known.
#[tauri::command]
pub async fn computer_backup_takeover_open(
    window: WebviewWindow,
    app: tauri::AppHandle,
) -> Result<(), String> {
    crate::require_local(&window)?;
    let id = restoring()?
        .asked
        .and_then(|asked| asked.takeover_id)
        .and_then(|id| uuid::Uuid::parse_str(&id).ok());
    match id {
        Some(id) => open(&app, &format!("https://frameleaf.cloud/i/takeover/{id}")),
        None => open(&app, "https://frameleaf.cloud/servers"),
    }
}

#[tauri::command]
pub async fn computer_backup_takeover_leave(window: WebviewWindow) -> Result<(), String> {
    crate::require_local(&window)?;
    blocking(leave).await
}

async fn opened(
    state: State<'_, ComputerBackup>,
    work: impl FnOnce() -> Result<Browser, String> + Send + 'static,
) -> Result<Vec<BackupDate>, String> {
    no_restore()?;
    let browser = blocking(work).await?;
    let dates = dates(&browser);
    *lock(&state.browser)? = Some(browser);
    Ok(dates)
}

#[tauri::command]
pub async fn computer_backup_takeover_key(
    window: WebviewWindow,
    state: State<'_, ComputerBackup>,
    code: String,
) -> Result<Vec<BackupDate>, String> {
    crate::require_local(&window)?;
    opened(state, move || open_with_code(&code)).await
}

#[tauri::command]
pub async fn computer_backup_takeover_copy(
    window: WebviewWindow,
    state: State<'_, ComputerBackup>,
    passphrase: String,
) -> Result<Vec<BackupDate>, String> {
    crate::require_local(&window)?;
    opened(state, move || open_with_copy(&passphrase)).await
}

#[tauri::command]
pub async fn computer_backup_takeover_folders(
    window: WebviewWindow,
    state: State<'_, ComputerBackup>,
    backup: String,
) -> Result<Vec<Place>, String> {
    crate::require_local(&window)?;
    no_restore()?;
    let picked = lock(&state.picked)?.clone();
    let browser = state.browser.clone();
    blocking(move || {
        let browser = lock(&browser)?;
        let browser = browser.as_ref().ok_or("computer_backup_not_open")?;
        places(browser, &backup, &backup::load_settings().folders, &picked)
    })
    .await
}

/// Where a folder of the older computer goes, chosen in the system's folder picker.
#[tauri::command]
pub async fn computer_backup_takeover_pick(
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, ComputerBackup>,
    name: String,
) -> Result<bool, String> {
    use tauri_plugin_dialog::DialogExt;
    crate::require_local(&window)?;
    let picker_app = app.clone();
    let Some(path) = blocking(move || {
        Ok(picker_app
            .dialog()
            .file()
            .set_title("Choose where it goes on this computer")
            .blocking_pick_folder()
            .and_then(|folder| folder.into_path().ok()))
    })
    .await?
    else {
        return Ok(false);
    };
    if crate::keep_offline::overlaps_configured_target(&app, &path) {
        return Err("computer_backup_contains_keep_offline".into());
    }
    let folders = backup::load_settings().folders;
    let mut picked = lock(&state.picked)?;
    if !may_go(&name, &path, &folders, &picked) {
        return Err("computer_backup_folder_invalid".into());
    }
    picked.insert(name, path);
    Ok(true)
}

#[tauri::command]
pub async fn computer_backup_takeover_restore(
    window: WebviewWindow,
    app: tauri::AppHandle,
    state: State<'_, ComputerBackup>,
    backup: String,
    names: Vec<String>,
) -> Result<Restored, String> {
    crate::require_local(&window)?;
    let picked = lock(&state.picked)?.clone();
    let keep_offline_targets = crate::keep_offline::configured_targets(&app);
    let result = run_restore(state.browser.clone(), backup, true, move |browser, key| {
        put_back(browser, key, &names, &picked, &keep_offline_targets)
    })
    .await?;
    crate::computer_backup_commands::emit_status(&window);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_goes_to_its_own_name_or_where_the_person_said_and_never_into_the_photo_library() {
        let folder = |name: &str, path: &str, photos| Folder {
            id: name.into(),
            name: name.into(),
            path: path.into(),
            on: true,
            photos,
        };
        let folders = [
            folder("Documents", "/home/Documents", false),
            folder("Photos Library", "/home/Photos Library.photoslibrary", true),
        ];
        let none = HashMap::new();
        let at = |name: &str, picked: &HashMap<String, PathBuf>| place(name, &folders, picked);
        assert_eq!(
            at("Documents", &none),
            Some(PathBuf::from("/home/Documents"))
        );
        assert_eq!(at("Archive", &none), None);
        assert_eq!(at("Photos Library", &none), None);
        let picked = HashMap::from([
            ("Archive".to_string(), PathBuf::from("/data/Archive")),
            ("Photos Library".to_string(), PathBuf::from("/data/Photos")),
        ]);
        assert_eq!(at("Archive", &picked), Some(PathBuf::from("/data/Archive")));
        assert_eq!(
            at("Photos Library", &picked),
            Some(PathBuf::from("/data/Photos"))
        );
    }

    #[test]
    fn a_chosen_place_is_never_in_or_above_another_folder_or_a_photo_library() {
        let root = std::env::temp_dir().join(format!("fl1868-place-{}", uuid::Uuid::new_v4()));
        let at = |path: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(&path).unwrap();
            path
        };
        let folder = |name: &str, path: PathBuf, photos: bool| Folder {
            id: name.into(),
            name: name.into(),
            path: path.to_string_lossy().into_owned(),
            on: !photos,
            photos,
        };
        let folders = [
            folder("Documents", at("Documents"), false),
            folder("Pictures", at("Pictures"), true),
        ];
        let picked = HashMap::from([("Archive".to_string(), at("Kept"))]);
        let may = |name: &str, path: PathBuf| may_go(name, &path, &folders, &picked);
        assert!(may("Videos", at("Videos")));
        assert!(may("Archive", at("Kept")) && may("Documents", at("Documents")));
        for path in [
            "Documents",
            "Documents/Old",
            "Pictures/Old",
            "Kept/more",
            "",
            "Old.photoslibrary/originals",
        ] {
            assert!(!may("Videos", at(path)), "{path}");
        }
        assert!(!may("Pictures", at("Pictures")));
        // The folder of that name here stays backed up, so the one put back goes neither in nor above it.
        assert!(!may("Documents", at("Documents/Restored")));
        assert!(!may("Documents", at("")));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_folder_put_back_keeps_its_name_and_the_folders_here_keep_their_place() {
        let folder = |name: &str, path: &str, on, photos| Folder {
            id: name.into(),
            name: name.into(),
            path: path.into(),
            on,
            photos,
        };
        let mut folders = vec![
            folder("Documents", "/here/Documents", true, false),
            folder("Pictures", "/here/Pictures", false, true),
            folder("Desktop", "/here/Desktop", false, false),
        ];
        back_up(&mut folders, folder("Documents", "/there", true, false));
        back_up(
            &mut folders,
            folder("Desktop", "/here/Desktop", true, false),
        );
        back_up(
            &mut folders,
            folder("Pictures", "/old pictures", true, false),
        );
        let shown: Vec<_> = folders
            .iter()
            .map(|f| (f.name.as_str(), f.path.as_str(), f.on))
            .collect();
        assert_eq!(
            shown,
            [
                ("Documents 2", "/here/Documents", true),
                ("Pictures 2", "/here/Pictures", false),
                ("Desktop", "/here/Desktop", true),
                ("Documents", "/there", true),
                ("Pictures", "/old pictures", true),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_put_back_through_a_link_to_the_folder_here_is_that_folder() {
        let root = std::env::temp_dir().join(format!("fl1848-link-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("Documents")).unwrap();
        std::os::unix::fs::symlink(root.join("Documents"), root.join("Linked")).unwrap();
        let folder = |path: PathBuf, on| Folder {
            id: "Documents".into(),
            name: "Documents".into(),
            path: path.to_string_lossy().into_owned(),
            on,
            photos: false,
        };
        let mut folders = vec![folder(root.join("Documents"), false)];
        back_up(&mut folders, folder(root.join("Linked"), true));
        assert_eq!(folders.len(), 1);
        assert!(folders[0].on);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn times_cloud_gives_are_read_as_milliseconds() {
        assert_eq!(milliseconds("1970-01-01T00:00:01.500Z"), Some(1500));
        assert_eq!(milliseconds("soon"), None);
    }

    /// The whole journey to a new computer, against tools/computer_backup_stand_in.mjs: one computer backs
    /// up, another is refused, asks, is turned down, asks again, is approved, opens the backups with the
    /// older one's key (and with its locked copy), puts the folders back and carries on the same backups.
    #[test]
    #[ignore = "needs the local Cloud stand-in; run by tools/test_computer_backup_e2e.mjs"]
    fn end_to_end_on_a_new_computer_against_local_cloud_and_s3_stand_ins() {
        use crate::computer_backup_cloud::{self as cloud_client, Poll};
        use backup::RunOptions;
        use std::fs;
        assert!(
            std::env::var("FRAMELEAF_CLOUD_URL")
                .is_ok_and(|url| url.starts_with("http://127.0.0.1:")),
            "only a local stand-in"
        );
        let _store = crate::credentials::use_test_store();
        let root = std::env::temp_dir().join(format!("fl1868-e2e-{}", uuid::Uuid::new_v4()));
        let computer = |name: &str| {
            let home = root.join(name).join("home");
            fs::create_dir_all(home.join("Documents")).unwrap();
            std::env::set_var("HOME", &home);
            std::env::set_var("USERPROFILE", &home);
            std::env::set_var(
                "FRAMELEAF_COMPUTER_BACKUP_DIR",
                root.join(name).join("data"),
            );
            crate::credentials::delete(backup::LINK_CREDENTIAL).unwrap();
            crate::credentials::delete(backup::KEY_CREDENTIAL).unwrap();
            home
        };
        let connect = |name: &str| {
            let cloud_url = cloud_client::cloud_url().unwrap();
            let (issuer, api) = cloud_client::discover(&cloud_url);
            let key = cloud_client::new_key();
            let start = cloud_client::device_start(&issuer, name, &key, "desktop/macos").unwrap();
            reqwest::blocking::get(&start.verification_uri_complete).unwrap();
            let Poll::Approved(token) =
                cloud_client::device_poll(&issuer, &start.device_code).unwrap()
            else {
                panic!("approved")
            };
            let id = uuid::Uuid::now_v7().to_string();
            cloud_client::register(
                &issuer,
                &api,
                &cloud_url,
                &token,
                &key,
                &id,
                name,
                "desktop/macos",
            )
            .unwrap()
        };
        let answer = |how: &str| {
            let url = cloud_client::cloud_url().unwrap();
            let url = url
                .join(&format!("stand-in/answer-takeover?answer={how}"))
                .unwrap();
            let sent = reqwest::blocking::Client::new().post(url).send().unwrap();
            sent.error_for_status().unwrap();
        };
        let now = RunOptions {
            now: true,
            offset_ms: 0,
        };
        let stage = || backup::load_settings().restoring.unwrap();

        // The old computer backs up its folders and one more.
        let old = computer("old");
        fs::write(old.join("Documents/Tax.xlsx"), b"taxes").unwrap();
        fs::create_dir_all(old.join("Archive")).unwrap();
        fs::write(old.join("Archive/1999.txt"), b"archive").unwrap();
        crate::credentials::save(backup::LINK_CREDENTIAL, &connect("Old Mac")).unwrap();
        let mut settings = backup::load_settings();
        backup::add_folder(&mut settings, &old.join("Archive")).unwrap();
        settings.enabled = true;
        backup::save_settings(&settings).unwrap();
        let code = backup::ensure_recovery_key().unwrap();
        assert!(backup::run(&now).unwrap());
        let old_id = backup::link().unwrap().unwrap().instance_id;
        let key = backup::recovery_key().unwrap().unwrap();
        let copy = engine::escrow::wrap_bucket_key(&key, "correct horse battery", None).unwrap();
        cloud()
            .unwrap()
            .call(
                reqwest::Method::PUT,
                "/v1/backup/escrow",
                Some(serde_json::to_value(copy).unwrap()),
            )
            .unwrap();
        // It has backups of its own, so it can't carry on another's.
        assert_eq!(begin().unwrap_err(), "machine-has-backups");
        settings.enabled = false;
        backup::save_settings(&settings).unwrap();
        assert_eq!(begin().unwrap_err(), "machine-has-backups");

        // A new computer that was connected for its own backups, and never made one, connects again.
        let home = computer("new");
        assert_eq!(begin().unwrap(), "connect");
        crate::credentials::save(backup::LINK_CREDENTIAL, &connect("New Mac")).unwrap();
        cloud().unwrap().grant("restore", None).unwrap();
        backup::ensure_recovery_key().unwrap();
        assert_eq!(begin().unwrap(), "connect");
        let before = backup::link().unwrap().unwrap();
        linked(connect("New Mac")).unwrap();
        assert!(
            Cloud::new(before).get("/v1/backup/usage").is_err(),
            "the first link is undone"
        );
        assert_eq!(begin().unwrap(), "go");

        // Asked, turned down, asked again; given up, which ends the request; asked once more and approved.
        let offered = machines().unwrap();
        assert_eq!(offered.len(), 1, "only a computer with backups");
        assert_eq!(offered[0].name, "Old Mac");
        assert_eq!(
            ask(uuid::Uuid::new_v4().to_string()).unwrap_err(),
            "computer_backup_takeover_gone"
        );
        ask(old_id.clone()).unwrap();
        check().unwrap();
        assert_eq!(stage().asked.unwrap().name, "Old Mac");
        answer("denied");
        check().unwrap();
        assert_eq!(
            (stage().asked, stage().ended.as_deref()),
            (None, Some("denied"))
        );
        // Removed on the account site while it waits: it can connect again, and ask again once that ends.
        ask(old_id.clone()).unwrap();
        leave().unwrap();
        assert!(stage().asked.is_some(), "a request that waits stays");
        cloud()
            .unwrap()
            .call(reqwest::Method::DELETE, "/v1/instance", None)
            .unwrap();
        assert!(check().is_err());
        assert_eq!(begin().unwrap(), "connect");
        linked(connect("New Mac")).unwrap();
        assert_eq!(ask(old_id.clone()).unwrap_err(), "takeover-pending");
        answer("expired");
        ask(old_id.clone()).unwrap();
        // Forgotten here, as when the app ended before its answer was saved, and taken up again.
        change(|settings| settings.restoring = Some(Restoring::default())).unwrap();
        machines().unwrap();
        assert_eq!(stage().asked.unwrap().instance_id, old_id);
        answer("approved");
        check().unwrap();
        assert_eq!(stage().taken.as_deref(), Some("Old Mac"));
        assert_eq!(backup::link().unwrap().unwrap().instance_id, old_id);
        // Giving up now leaves the backups here, and no key is made that does not belong to them.
        leave().unwrap();
        assert_eq!(begin().unwrap(), "go");
        assert!(stage().locked() && backup::recovery_key().unwrap().is_none());
        assert_eq!(
            backup::ensure_recovery_key().unwrap_err(),
            "computer_backup_key_missing"
        );

        // The key: a wrong one, the locked copy, then the older computer's own.
        let wrong = engine::recovery_code(&[7; 32]);
        for wrong in ["FLRK-1234", wrong.as_str()] {
            let refused = open_with_code(wrong).err();
            assert_eq!(refused.as_deref(), Some("computer_backup_key_wrong"));
        }
        assert!(stage().locked() && backup::recovery_key().unwrap().is_none());
        assert_eq!(
            open_with_copy("battery staple").err().as_deref(),
            Some("computer_backup_passphrase_wrong")
        );
        open_with_copy("correct horse battery").unwrap();
        let browser = open_with_code(&code.to_lowercase()).unwrap();
        assert_eq!(backup::ensure_recovery_key().unwrap(), code);
        assert!(stage().opened && backup::load_settings().locked_copy);

        // Back on this computer: Documents into its own, Archive where the person says.
        let newest = browser.snapshots[0].0.clone();
        let mut picked = HashMap::new();
        let folders = backup::load_settings().folders;
        let shown = places(&browser, &newest, &folders, &picked).unwrap();
        let path = |name: &str| {
            shown
                .iter()
                .find(|place| place.name == name)
                .unwrap()
                .path
                .clone()
        };
        assert_eq!(path("Archive"), None);
        assert_eq!(
            path("Documents").map(PathBuf::from),
            Some(home.join("Documents"))
        );
        let names = ["Documents".to_string(), "Archive".to_string()];
        assert_eq!(
            put_back(&browser, &newest, &names, &picked, &[]).unwrap_err(),
            "computer_backup_place_unknown"
        );
        fs::write(home.join("Documents/Tax.xlsx"), b"newer").unwrap();
        picked.insert("Archive".into(), home.join("Kept"));
        assert_eq!(
            put_back(
                &browser,
                &newest,
                &names,
                &picked,
                &[home.join("Documents").join("Frameleaf Offline")],
            )
            .unwrap_err(),
            "computer_backup_contains_keep_offline"
        );
        let result = put_back(&browser, &newest, &names, &picked, &[]).unwrap();
        assert_eq!((result.files, result.moved_aside.len()), (2, 1));
        // Tried again, what is back is left.
        let again = put_back(&browser, &newest, &names, &picked, &[]).unwrap();
        assert_eq!((again.files, again.moved_aside.len()), (0, 0));
        assert_eq!(fs::read(home.join("Documents/Tax.xlsx")).unwrap(), b"taxes");
        assert_eq!(fs::read(&result.moved_aside[0].1).unwrap(), b"newer");
        assert_eq!(fs::read(home.join("Kept/1999.txt")).unwrap(), b"archive");

        let settings = backup::load_settings();
        assert_eq!(settings.schedule.keep, "forever");
        let mut library = settings.clone();
        library.folders.push(Folder {
            id: "p".into(),
            name: "Photos Library".into(),
            path: "/p".into(),
            on: true,
            photos: true,
        });
        library.places = vec![
            ("Photos Library".into(), "/p".into()),
            ("Kept".into(), "/k".into()),
        ];
        let (folders, places) = library.homes();
        assert!(folders.iter().all(|folder| !folder.photos));
        assert_eq!(places, [("Kept".to_string(), "/k".to_string())]);

        // Its own instance had ended before the answer was read, so the wait is counted from then.
        let wait = settings.writes_from.unwrap() - backup::now_ms();
        assert!((FENCE_MS - 60_000..=FENCE_MS).contains(&wait), "{wait}");
        change(|settings| settings.writes_from = Some(backup::now_ms() + 2000)).unwrap();

        // Carried on: nothing until Cloud takes backups again, then the same history goes on.
        change(|settings| (settings.enabled, settings.restoring) = (true, None)).unwrap();
        assert!(
            !backup::run(&now).unwrap(),
            "Cloud still keeps backups waiting"
        );
        assert!(backup::load_state().runs.is_empty());
        std::thread::sleep(std::time::Duration::from_secs(3));
        assert!(backup::run(&now).unwrap());
        assert!(
            backup::load_state().runs[0].ok,
            "{:?}",
            backup::load_state().runs[0]
        );
        let history = cloud()
            .unwrap()
            .get(&format!("/v2/backup/snapshots?vaultId={old_id}"))
            .unwrap();
        assert_eq!(history["head"]["sequence"], 2);
        let browser = backup::open_browser().unwrap();
        assert_eq!(browser.snapshots.len(), 2);
        let items = browser
            .list(&browser.snapshots[0].0, &["Archive".into()])
            .unwrap();
        assert_eq!(items[0].name, "1999.txt");
        assert_eq!(
            cloud().unwrap().ask_takeover(&old_id).unwrap_err().code,
            "machine-has-backups"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
