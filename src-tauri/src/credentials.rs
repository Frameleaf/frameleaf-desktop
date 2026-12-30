use crate::connection::{photo_session_scope, DeviceIdentity, SavedConnection};
#[cfg(any(not(target_os = "macos"), test))]
use crate::credential_parts::Slots;
use crate::worker::{persist_checkpoint, SavedWorker};
#[cfg(any(not(target_os = "macos"), test))]
use keyring::{Entry, Error};
#[cfg(target_os = "macos")]
#[path = "macos_keychain.rs"]
mod macos;
use serde::{de::DeserializeOwned, Serialize};
use std::borrow::Cow;
use std::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

static INSTALLATION_LOCK: Mutex<()> = Mutex::new(());
static WORKER_LOCK: Mutex<()> = Mutex::new(());
static WATCH_INDEX_LOCK: Mutex<()> = Mutex::new(());

/// Credential store entry listing dynamic watched-folder slots beyond the legacy 7 slots.
pub(crate) const WATCH_INDEX: &str = "photo-folder-watch-index";
fn worker_lock(account: &str) -> Result<Option<MutexGuard<'static, ()>>, String> {
    if account == "worker-session" {
        return WORKER_LOCK
            .lock()
            .map(Some)
            .map_err(|_| "credential_store_unavailable".into());
    }
    Ok(None)
}

#[cfg(any(not(target_os = "macos"), test))]
const SERVICE: &str = "app.frameleaf.desktop";
pub fn load<T: DeserializeOwned>(account: &str) -> Result<Option<T>, String> {
    let _lock = worker_lock(account)?;
    load_record(&source_account(account)?)
}
fn load_record<T: DeserializeOwned>(account: &str) -> Result<Option<T>, String> {
    read_record(account, Prompt::Silent)
}

#[repr(u32)]
#[derive(Clone, Copy)]
pub(super) enum Prompt {
    Silent,
    Foreground,
    Retry,
}

/// Interactive access is requested only by local foreground credential commands.
pub fn load_interactive<T: DeserializeOwned>(
    account: &str,
    window: &tauri::WebviewWindow,
    retry: bool,
) -> Result<Option<T>, String> {
    let _lock = worker_lock(account)?;
    read_record(account, foreground_prompt(window, retry))
}

fn foreground_prompt(window: &tauri::WebviewWindow, retry: bool) -> Prompt {
    if !window.is_focused().unwrap_or(false) {
        Prompt::Silent
    } else if retry {
        Prompt::Retry
    } else {
        Prompt::Foreground
    }
}

/// New user-presence items are added without a grant. Read the actual item once before
/// using the sign-in so subsequent noninteractive refreshes inherit the authorized context.
pub fn confirm_new_sign_in<T: Serialize>(
    _account: &str,
    _value: &T,
    _window: &tauri::WebviewWindow,
) -> Result<(), String> {
    #[cfg(all(target_os = "macos", not(test)))]
    {
        let bytes =
            Zeroizing::new(serde_json::to_vec(_value).map_err(|_| "credential_record_invalid")?);
        macos::confirm(_account, &bytes, foreground_prompt(_window, true))?;
    }
    Ok(())
}

/// Save a new sign-in and keep it only once the person has confirmed it. The caller revokes a
/// sign-in that fails here, so the copy saved a moment ago must not stay behind.
pub fn save_confirmed<T: Serialize>(
    account: &str,
    value: &T,
    confirm: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    save(account, value)?;
    confirm().inspect_err(|error| {
        // A changed item is no longer the one saved here, so it is left alone.
        if error != "credential_confirmation_changed" {
            // The first error is the one to act on; this one says why pairing again may be refused.
            if let Err(code) = delete(account) {
                eprintln!("credential_unconfirmed_not_removed: {code}");
            }
        }
    })
}

#[cfg(all(target_os = "macos", not(test)))]
fn read_record<T: DeserializeOwned>(account: &str, prompt: Prompt) -> Result<Option<T>, String> {
    macos::read(account, prompt)
}

#[cfg(any(not(target_os = "macos"), test))]
fn read_record<T: DeserializeOwned>(account: &str, _prompt: Prompt) -> Result<Option<T>, String> {
    let Some(value) = stored(account)? else {
        return Ok(None);
    };
    serde_json::from_str(&value)
        .map(Some)
        .map_err(|_| "credential_record_invalid".into())
}

/// The operating system's store, one credential per name.
#[cfg(any(not(target_os = "macos"), test))]
struct Keyring;
#[cfg(any(not(target_os = "macos"), test))]
impl Slots for Keyring {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>, String> {
        let entry = Entry::new(SERVICE, name).map_err(|_| "credential_store_unavailable")?;
        match entry.get_password() {
            Ok(value) => Ok(Some(Zeroizing::new(value))),
            Err(Error::NoEntry) => Ok(None),
            Err(_) => Err("credential_store_locked_or_unavailable".into()),
        }
    }
    fn set(&self, name: &str, value: &str) -> Result<(), String> {
        Entry::new(SERVICE, name)
            .map_err(|_| "credential_store_unavailable")?
            .set_password(value)
            .map_err(|_| "credential_store_locked_or_unavailable".into())
    }
    fn delete(&self, name: &str) -> Result<(), String> {
        match Entry::new(SERVICE, name)
            .map_err(|_| "credential_store_unavailable")?
            .delete_credential()
        {
            Ok(()) | Err(Error::NoEntry) => Ok(()),
            Err(_) => Err("credential_store_locked_or_unavailable".into()),
        }
    }
}

// A store for the calling test alone, with the Windows size limit, in place of the real one.
#[cfg(test)]
thread_local! {
    static TEST_STORE: std::cell::RefCell<Option<crate::credential_parts::Memory>> =
        const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
pub(crate) fn use_test_store() -> crate::credential_parts::Memory {
    let store = crate::credential_parts::Memory::default();
    TEST_STORE.with(|slot| *slot.borrow_mut() = Some(store.clone()));
    store
}

// Windows holds 1,280 characters in one credential; longer records are stored in parts there.
#[cfg(any(not(target_os = "macos"), test))]
fn stored(account: &str) -> Result<Option<Zeroizing<String>>, String> {
    #[cfg(test)]
    if let Some(store) = TEST_STORE.with(|slot| slot.borrow().clone()) {
        return crate::credential_parts::read(&store, account);
    }
    #[cfg(windows)]
    return crate::credential_parts::read(&Keyring, account);
    #[cfg(not(windows))]
    Keyring.get(account)
}
#[cfg(any(not(target_os = "macos"), test))]
fn store(account: &str, value: &str) -> Result<(), String> {
    #[cfg(test)]
    if let Some(store) = TEST_STORE.with(|slot| slot.borrow().clone()) {
        return crate::credential_parts::write(
            &store,
            account,
            value,
            crate::credential_parts::LIMIT,
        );
    }
    #[cfg(windows)]
    return crate::credential_parts::write(
        &Keyring,
        account,
        value,
        crate::credential_parts::LIMIT,
    );
    #[cfg(not(windows))]
    Keyring.set(account, value)
}
#[cfg(any(not(target_os = "macos"), test))]
fn remove(account: &str) -> Result<(), String> {
    #[cfg(test)]
    if let Some(store) = TEST_STORE.with(|slot| slot.borrow().clone()) {
        return crate::credential_parts::delete(&store, account);
    }
    #[cfg(windows)]
    return crate::credential_parts::delete(&Keyring, account);
    #[cfg(not(windows))]
    Keyring.delete(account)
}
pub fn save<T: Serialize>(account: &str, value: &T) -> Result<(), String> {
    let _lock = worker_lock(account)?;
    save_record(&source_account(account)?, value)
}
fn save_record<T: Serialize>(account: &str, value: &T) -> Result<(), String> {
    let data =
        Zeroizing::new(serde_json::to_string(value).map_err(|_| "credential_record_invalid")?);
    #[cfg(all(target_os = "macos", not(test)))]
    return macos::write(account, data.as_bytes());
    #[cfg(any(not(target_os = "macos"), test))]
    store(account, &data)
}
pub fn delete(account: &str) -> Result<(), String> {
    let _lock = worker_lock(account)?;
    delete_record(&source_account(account)?)
}

fn delete_record(account: &str) -> Result<(), String> {
    #[cfg(all(target_os = "macos", not(test)))]
    return macos::delete(account);
    #[cfg(any(not(target_os = "macos"), test))]
    remove(account)
}
fn is_source_scoped(account: &str) -> bool {
    account == crate::source_consent::CREDENTIAL
        || account == crate::drop_import::CREDENTIAL
        || account == WATCH_INDEX
        || crate::folder_watch::is_watch_slot(account)
}

fn normalized_dynamic_slots(raw: Vec<String>) -> Vec<String> {
    let mut dynamic: Vec<(u32, String)> = raw
        .into_iter()
        .filter_map(|slot| {
            let number = crate::folder_watch::slot_number(&slot)?;
            (!crate::folder_watch::SLOTS.contains(&slot.as_str())).then_some((number, slot))
        })
        .collect();
    dynamic.sort_by_key(|(number, _)| *number);
    dynamic.dedup_by(|a, b| a.0 == b.0);
    dynamic.into_iter().map(|(_, slot)| slot).collect()
}

fn merged_watch_slots(dynamic: Vec<String>) -> Vec<String> {
    let mut slots: Vec<String> = crate::folder_watch::SLOTS
        .into_iter()
        .map(str::to_owned)
        .collect();
    slots.extend(normalized_dynamic_slots(dynamic));
    slots
}

fn source_approval_accounts(watch_slots: &[String]) -> Vec<String> {
    let mut accounts = Vec::with_capacity(2 + watch_slots.len());
    accounts.push(crate::source_consent::CREDENTIAL.to_owned());
    accounts.push(crate::drop_import::CREDENTIAL.to_owned());
    accounts.extend(watch_slots.iter().cloned());
    accounts
}

fn load_watch_index_for_scope(scope: Option<&str>) -> Result<Vec<String>, String> {
    let key = match scope {
        Some(scope) => format!("{WATCH_INDEX}-{scope}"),
        None => WATCH_INDEX.to_owned(),
    };
    Ok(normalized_dynamic_slots(
        load_record::<Vec<String>>(&key)?.unwrap_or_default(),
    ))
}

/// Every watched-folder slot for the active session: legacy slots plus any indexed dynamic slots.
pub(crate) fn watch_slots() -> Result<Vec<String>, String> {
    let dynamic = load::<Vec<String>>(WATCH_INDEX)?.unwrap_or_default();
    Ok(merged_watch_slots(dynamic))
}

/// Every watched-folder slot for `saved`, without reading `"connection"`.
pub(crate) fn watch_slots_for(saved: &SavedConnection) -> Result<Vec<String>, String> {
    let dynamic = load_source::<Vec<String>>(WATCH_INDEX, saved)?.unwrap_or_default();
    Ok(merged_watch_slots(dynamic))
}

/// Every watched-folder slot for a known session scope (or legacy unscoped records when `None`),
/// without reading user-presence connection items.
pub(crate) fn watch_slots_for_scope(scope: Option<&str>) -> Result<Vec<String>, String> {
    let dynamic = load_watch_index_for_scope(scope)?;
    Ok(merged_watch_slots(dynamic))
}

/// Record a dynamic watched-folder slot (> legacy 8) before writing its consent approval so
/// startup, sign-out, library removal, and abandoned-stage sweeps always discover it.
pub(crate) fn register_watch_slot(slot: &str) -> Result<(), String> {
    if !crate::folder_watch::is_watch_slot(slot) {
        return Err("source_control_invalid".into());
    }
    if crate::folder_watch::SLOTS.contains(&slot) {
        return Ok(());
    }
    let _lock = WATCH_INDEX_LOCK
        .lock()
        .map_err(|_| "credential_store_unavailable")?;
    let mut slots = normalized_dynamic_slots(load::<Vec<String>>(WATCH_INDEX)?.unwrap_or_default());
    if !slots.iter().any(|existing| existing == slot) {
        slots.push(slot.to_owned());
        slots = normalized_dynamic_slots(slots);
        save(WATCH_INDEX, &slots)?;
    }
    Ok(())
}

/// Remove a dynamic watched-folder slot from the index after its approval has been deleted.
pub(crate) fn unregister_watch_slot(slot: &str) -> Result<(), String> {
    if crate::folder_watch::SLOTS.contains(&slot) {
        return Ok(());
    }
    let _lock = WATCH_INDEX_LOCK
        .lock()
        .map_err(|_| "credential_store_unavailable")?;
    let mut slots = normalized_dynamic_slots(load::<Vec<String>>(WATCH_INDEX)?.unwrap_or_default());
    let before = slots.len();
    slots.retain(|existing| existing != slot);
    if slots.len() == before {
        return Ok(());
    }
    if slots.is_empty() {
        delete(WATCH_INDEX)
    } else {
        save(WATCH_INDEX, &slots)
    }
}

fn scoped_source_account(account: &str, saved: &SavedConnection) -> String {
    // Consent is signed for the precise photo session, even when the same account signs in again.
    format!("{account}-{}", photo_session_scope(saved))
}

/// Re-read approval without opening the user-presence connection item on the job's hot path.
pub(crate) fn load_source<T: DeserializeOwned>(
    account: &str,
    saved: &SavedConnection,
) -> Result<Option<T>, String> {
    if saved.server_id.is_empty() {
        return load_record(account);
    }
    load_record(&scoped_source_account(account, saved))
}

/// Re-read a source approval for a known session scope (or legacy unscoped slot when `None`),
/// without opening user-presence connection credentials.
pub(crate) fn load_source_for_scope<T: DeserializeOwned>(
    account: &str,
    scope: Option<&str>,
) -> Result<Option<T>, String> {
    match scope {
        Some(scope) if crate::native_runtime::digest_valid(scope, 64) => {
            load_record(&format!("{account}-{scope}"))
        }
        Some(_) => Ok(None),
        None => load_record(account),
    }
}

fn source_account(account: &str) -> Result<Cow<'_, str>, String> {
    if is_source_scoped(account) {
        if let Some(saved) = load_record::<SavedConnection>("connection")? {
            if !saved.server_id.is_empty() {
                return Ok(Cow::Owned(scoped_source_account(account, &saved)));
            }
        }
    }
    Ok(Cow::Borrowed(account))
}

pub(crate) fn migrate_source_approvals(saved: &SavedConnection) -> Result<(), String> {
    if saved.server_id.is_empty() {
        return Ok(());
    }
    let legacy_dynamic = load_watch_index_for_scope(None)?;
    let watch_slots = merged_watch_slots(legacy_dynamic.clone());
    let mut migrated_dynamic = Vec::new();
    for account in source_approval_accounts(&watch_slots) {
        if let Some(consent) = load_record::<crate::source_consent::Consent>(&account)? {
            if consent.require(saved, &identity()?).is_ok() {
                let scoped = scoped_source_account(&account, saved);
                if load_record::<crate::source_consent::Consent>(&scoped)?.is_none() {
                    save_record(&scoped, &consent)?;
                }
                if crate::folder_watch::is_watch_slot(&account)
                    && !crate::folder_watch::SLOTS.contains(&account.as_str())
                {
                    migrated_dynamic.push(account.clone());
                }
                delete_record(&account)?;
            }
        }
    }
    if !migrated_dynamic.is_empty() {
        let _lock = WATCH_INDEX_LOCK
            .lock()
            .map_err(|_| "credential_store_unavailable")?;
        let scope = photo_session_scope(saved);
        let mut scoped_slots = load_watch_index_for_scope(Some(&scope))?;
        scoped_slots.extend(migrated_dynamic);
        let scoped_slots = normalized_dynamic_slots(scoped_slots);
        save_record(&scoped_source_account(WATCH_INDEX, saved), &scoped_slots)?;
    }
    if !legacy_dynamic.is_empty() {
        let mut remaining = Vec::new();
        for slot in legacy_dynamic {
            if load_record::<crate::source_consent::Consent>(&slot)?.is_some() {
                remaining.push(slot);
            }
        }
        if remaining.is_empty() {
            delete_record(WATCH_INDEX)?;
        } else {
            save_record(WATCH_INDEX, &remaining)?;
        }
    }
    Ok(())
}

pub(crate) fn delete_source_scope(scope: &str) -> Result<(), String> {
    if !crate::native_runtime::digest_valid(scope, 64) {
        return Err("credential_record_invalid".into());
    }
    let dynamic = load_watch_index_for_scope(Some(scope))?;
    let watch_slots = merged_watch_slots(dynamic);
    for account in source_approval_accounts(&watch_slots) {
        delete_record(&format!("{account}-{scope}"))?;
    }
    // Delete the index only after every slot approval is gone so retries never lose track.
    delete_record(&format!("{WATCH_INDEX}-{scope}"))?;
    Ok(())
}

pub(crate) fn delete_source_approvals(saved: Option<&SavedConnection>) -> bool {
    let mut cleared = true;
    let mut dynamic = Vec::new();
    let scope = saved
        .filter(|saved| !saved.server_id.is_empty())
        .map(photo_session_scope);
    if let Some(scope) = scope.as_deref() {
        match load_watch_index_for_scope(Some(scope)) {
            Ok(slots) => dynamic.extend(slots),
            Err(_) => cleared = false,
        }
    }
    match load_watch_index_for_scope(None) {
        Ok(slots) => dynamic.extend(slots),
        Err(_) => cleared = false,
    }
    let watch_slots = merged_watch_slots(dynamic);
    let mut slots_cleared = true;
    for account in source_approval_accounts(&watch_slots) {
        if let Some(saved) = saved {
            slots_cleared &= delete_record(&scoped_source_account(&account, saved)).is_ok();
        }
        slots_cleared &= delete_record(&account).is_ok();
    }
    cleared &= slots_cleared;
    if slots_cleared {
        if let Some(saved) = saved {
            cleared &= delete_record(&scoped_source_account(WATCH_INDEX, saved)).is_ok();
        }
        cleared &= delete_record(WATCH_INDEX).is_ok();
    }
    cleared
}

pub fn identity() -> Result<DeviceIdentity, String> {
    identity_with_prompt(Prompt::Silent)
}

// An explicitly requested sign-in can authorize the old installation key during migration.
// The migrated operational item needs no user-presence prompt for subsequent worker reads.
pub fn foreground_identity(window: &tauri::WebviewWindow) -> Result<DeviceIdentity, String> {
    identity_with_prompt(foreground_prompt(window, true)).map_err(|code| {
        if code == "credential_unlock_required" {
            "credential_device_unlock_required".into()
        } else {
            code
        }
    })
}
pub fn unlock_existing_identity(window: &tauri::WebviewWindow) -> Result<(), String> {
    let _lock = process_lock()?;
    read_record::<DeviceIdentity>("installation", foreground_prompt(window, true)).map(|_| ())
}
fn identity_with_prompt(prompt: Prompt) -> Result<DeviceIdentity, String> {
    let _lock = process_lock()?;
    if let Some(identity) = read_record("installation", prompt)? {
        return Ok(identity);
    }
    // Only making the identity is kept to one process at a time (the window and the backup
    // agent can both start first): reading one that exists never waits on, or fails for, the lock.
    let _system = crate::credential_lock::acquire()?;
    if let Some(identity) = load_record("installation")? {
        return Ok(identity);
    }
    let identity = DeviceIdentity::generate();
    save_record("installation", &identity)?;
    Ok(identity)
}

pub fn save_worker_checkpoint(expected: &SavedWorker, next: &SavedWorker) -> Result<(), String> {
    let _lock = worker_lock("worker-session")?;
    let current = load_record::<SavedWorker>("worker-session")?;
    persist_checkpoint(current.as_ref(), expected, next, |value| {
        save_record("worker-session", value)
    })
}

fn process_lock() -> Result<MutexGuard<'static, ()>, String> {
    INSTALLATION_LOCK
        .lock()
        .map_err(|_| "credential_store_unavailable".into())
}
#[cfg(all(test, windows))]
mod windows_limit_tests {
    use super::*;
    use crate::credential_parts::{delete, read, write, LIMIT};

    /// The real Credential Manager, under a name of this test's own. Hosted runners only.
    #[test]
    fn credential_manager_refuses_a_long_record_whole_and_keeps_it_in_parts() {
        if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
            return;
        }
        let account = format!("test-parts-{}", uuid::Uuid::new_v4());
        let long = format!("{{\"token\":\"{}\"}}", "t".repeat(6000));
        assert!(
            Keyring.set(&account, &long).is_err(),
            "Windows holds 1,280 characters in one credential"
        );
        assert!(Keyring.set(&account, &"t".repeat(LIMIT)).is_ok());

        write(&Keyring, &account, &long, LIMIT).unwrap();
        assert_eq!(*read(&Keyring, &account).unwrap().unwrap(), long);
        delete(&Keyring, &account).unwrap();
        assert!(read(&Keyring, &account).unwrap().is_none());
        assert!(Keyring
            .get(&format!("{account}#part-a-0"))
            .unwrap()
            .is_none());
    }
}

#[cfg(test)]
mod library_switch_source_scope_tests {
    use super::*;

    #[test]
    fn source_approvals_follow_only_the_original_library_account_and_session() {
        let original = SavedConnection {
            server: "https://example.invalid/".into(),
            server_id: "server".into(),
            account_id: "account".into(),
            name: "Fixture".into(),
            token: "fixture".into(),
            device_name: "Desktop".into(),
            mode: "client-worker".into(),
            device_id: None,
            network: None,
            signed_in_at: None,
        };
        let account = crate::source_consent::CREDENTIAL;
        let original_key = scoped_source_account(account, &original);
        let mut different = original.clone();
        different.server_id = "different-library".into();
        assert_ne!(scoped_source_account(account, &different), original_key);
        different.server_id = original.server_id.clone();
        different.account_id = "different-account".into();
        assert_ne!(scoped_source_account(account, &different), original_key);
        different.account_id = original.account_id.clone();
        different.token = "new-session".into();
        assert_ne!(scoped_source_account(account, &different), original_key);
        different.token = original.token.clone();
        assert_eq!(scoped_source_account(account, &different), original_key);
    }

    #[test]
    #[ignore = "uses a process-local synthetic Keychain; run alone"]
    fn job_rereads_only_its_scoped_approval_when_connection_cannot_be_read() {
        crate::ml_transport::native_nas_tests::install_test_keyring();
        let mut saved = SavedConnection {
            server: "https://example.invalid/".into(),
            server_id: "server".into(),
            account_id: "account".into(),
            name: "Fixture".into(),
            token: "fixture".into(),
            device_name: "Desktop".into(),
            mode: "client-worker".into(),
            device_id: None,
            network: None,
            signed_in_at: None,
        };
        let account = crate::source_consent::CREDENTIAL;
        let approval = scoped_source_account(account, &saved);
        save_record("connection", &"unreadable as a saved connection").unwrap();
        save_record(&approval, &"signed approval fixture").unwrap();
        assert!(load::<String>(account).is_err());
        assert_eq!(
            load_source::<String>(account, &saved).unwrap().as_deref(),
            Some("signed approval fixture")
        );
        saved.token = "different-token".into();
        assert!(load_source::<String>(account, &saved).unwrap().is_none());
        saved.token = "fixture".into();
        delete_record(&approval).unwrap();
        assert!(load_source::<String>(account, &saved).unwrap().is_none());
    }
}

#[cfg(test)]
mod save_confirmed_tests {
    use super::*;

    #[test]
    fn a_sign_in_that_is_not_confirmed_is_not_left_saved() {
        let _store = use_test_store();
        let account = crate::manager::CREDENTIAL;
        let saved = || load::<String>(account).unwrap();

        for code in [
            "credential_unlock_required",
            "credential_confirmation_unavailable",
        ] {
            let refused = save_confirmed(account, &"revoked", || {
                assert_eq!(saved().as_deref(), Some("revoked"));
                Err(code.into())
            });
            assert_eq!(refused.unwrap_err(), code);
            assert_eq!(saved(), None);
        }

        // Something else saved its own sign-in meanwhile: that one is not ours to remove.
        let changed = save_confirmed(account, &"revoked", || {
            save(account, &"another")?;
            Err("credential_confirmation_changed".into())
        });
        assert_eq!(changed.unwrap_err(), "credential_confirmation_changed");
        assert_eq!(saved().as_deref(), Some("another"));

        save_confirmed(account, &"confirmed", || Ok(())).unwrap();
        assert_eq!(saved().as_deref(), Some("confirmed"));
    }

    #[test]
    fn dynamic_watch_slots_beyond_eight_are_indexed_discovered_and_cleaned_up() {
        let store = use_test_store();
        let saved = SavedConnection {
            server: "https://nas.test/".into(),
            server_id: "server-1".into(),
            account_id: "account-1".into(),
            name: "Owner".into(),
            token: "session-token".into(),
            device_name: "Desktop".into(),
            mode: "client-worker".into(),
            device_id: Some("device-1".into()),
            network: None,
            signed_in_at: None,
        };
        save_record("connection", &saved).unwrap();
        let scope = photo_session_scope(&saved);

        // Register dynamic slots 9, 10, and 15 and store scoped approvals under them.
        for slot in [
            "photo-folder-watch-9",
            "photo-folder-watch-10",
            "photo-folder-watch-15",
        ] {
            register_watch_slot(slot).unwrap();
            save(slot, &format!("approval-{slot}")).unwrap();
        }
        let discovered = watch_slots_for(&saved).unwrap();
        assert!(discovered.contains(&"photo-folder-watch-2".to_string()));
        assert!(discovered.contains(&"photo-folder-watch-8".to_string()));
        assert!(discovered.contains(&"photo-folder-watch-9".to_string()));
        assert!(discovered.contains(&"photo-folder-watch-10".to_string()));
        assert!(discovered.contains(&"photo-folder-watch-15".to_string()));
        assert_eq!(
            load_source::<String>("photo-folder-watch-15", &saved)
                .unwrap()
                .as_deref(),
            Some("approval-photo-folder-watch-15")
        );

        // Unregistering one dynamic slot removes it from the index without losing the others.
        delete("photo-folder-watch-10").unwrap();
        unregister_watch_slot("photo-folder-watch-10").unwrap();
        let after_remove = watch_slots_for(&saved).unwrap();
        assert!(!after_remove.contains(&"photo-folder-watch-10".to_string()));
        assert!(after_remove.contains(&"photo-folder-watch-9".to_string()));
        assert!(after_remove.contains(&"photo-folder-watch-15".to_string()));

        // Deleting the library scope deletes every dynamic slot AND the index itself.
        delete_source_scope(&scope).unwrap();
        assert_eq!(
            load_source::<String>("photo-folder-watch-9", &saved).unwrap(),
            None
        );
        assert_eq!(
            load_source::<String>("photo-folder-watch-15", &saved).unwrap(),
            None
        );
        assert_eq!(watch_slots_for(&saved).unwrap().len(), 7);

        // Sign-out cleanup (`delete_source_approvals`) also clears dynamic slots + index.
        register_watch_slot("photo-folder-watch-12").unwrap();
        save("photo-folder-watch-12", &"approval-12").unwrap();
        assert!(delete_source_approvals(Some(&saved)));
        assert_eq!(
            load_source::<String>("photo-folder-watch-12", &saved).unwrap(),
            None
        );
        assert_eq!(watch_slots_for(&saved).unwrap().len(), 7);
        assert!(!store
            .values
            .borrow()
            .keys()
            .any(|key| key.starts_with("photo-folder-watch-")));
    }

    #[test]
    fn all_configured_paths_covers_dynamic_slots_other_libraries_and_legacy_fallback() {
        let _store = use_test_store();
        let active = SavedConnection {
            server: "https://nas-a.test/".into(),
            server_id: "server-a".into(),
            account_id: "account-a".into(),
            name: "Active".into(),
            token: "token-a".into(),
            device_name: "Desktop".into(),
            mode: "client-worker".into(),
            device_id: Some("device-1".into()),
            network: None,
            signed_in_at: None,
        };
        let other = SavedConnection {
            server: "https://nas-b.test/".into(),
            server_id: "server-b".into(),
            account_id: "account-b".into(),
            name: "Other".into(),
            token: "token-b".into(),
            device_name: "Desktop".into(),
            mode: "client-worker".into(),
            device_id: Some("device-1".into()),
            network: None,
            signed_in_at: None,
        };
        let other_scope = photo_session_scope(&other);
        let mut third = other.clone();
        third.token = "token-c".into();
        let legacy_scope = photo_session_scope(&third);
        let consent_json = |path: &str, watch: bool| {
            serde_json::json!({
                "approval": {
                    "scope": {
                        "version": 1,
                        "sourceId": "source-1",
                        "server": "https://nas-a.test/",
                        "serverId": "server-a",
                        "accountId": "account-a",
                        "deviceId": "device-1",
                        "installationId": "install-1",
                        "root": path,
                        "rootIdentity": "root-id",
                        "maxItemBytes": 1024,
                        "allowDownload": false
                    },
                    "signature": "sig"
                },
                "sessionSignature": "sess-sig",
                "name": "Folder",
                "allowDownload": false,
                "registered": true,
                "watch": watch
            })
        };

        // Active library: dynamic slot 9 (watched) + legacy slot 3 (not watched).
        save_record("connection", &active).unwrap();
        register_watch_slot("photo-folder-watch-9").unwrap();
        save(
            "photo-folder-watch-9",
            &consent_json("/Users/test/ActiveDynamic9", true),
        )
        .unwrap();
        save(
            "photo-folder-watch-3",
            &consent_json("/Users/test/OneTimeImportOnly", false),
        )
        .unwrap();

        // Second approved library: dynamic slot 11 (watched).
        let other_index_key = format!("{WATCH_INDEX}-{other_scope}");
        save_record(&other_index_key, &vec!["photo-folder-watch-11"]).unwrap();
        save_record(
            &format!("photo-folder-watch-11-{other_scope}"),
            &consent_json("/Users/test/OtherLibraryDynamic11", true),
        )
        .unwrap();

        // Third approved library: corrupt watch index falls back to legacy SLOTS (slot 2).
        let legacy_index_key = format!("{WATCH_INDEX}-{legacy_scope}");
        save_record(&legacy_index_key, &"not-a-slot-array").unwrap();
        save_record(
            &format!("photo-folder-watch-2-{legacy_scope}"),
            &consent_json("/Users/test/CorruptIndexLegacy2", true),
        )
        .unwrap();

        // Record the other two libraries in the non-secret approved-libraries index.
        let other_cleanup = crate::offline_albums::CleanupScope::from_saved(&other).unwrap();
        let third_cleanup = crate::offline_albums::CleanupScope::from_saved(&third).unwrap();
        save_record(
            "approved-libraries",
            &serde_json::json!([
                {
                    "display": { "id": "b".repeat(64), "server": "https://nas-b.test/", "name": "Other" },
                    "cleanup_scope": other_cleanup
                },
                {
                    "display": { "id": "c".repeat(64), "server": "https://nas-b.test/", "name": "Third" },
                    "cleanup_scope": third_cleanup
                }
            ]),
        )
        .unwrap();

        let paths = crate::folder_watch::all_configured_paths(&active);
        assert!(paths.contains(&std::path::PathBuf::from("/Users/test/ActiveDynamic9")));
        assert!(paths.contains(&std::path::PathBuf::from(
            "/Users/test/OtherLibraryDynamic11"
        )));
        assert!(paths.contains(&std::path::PathBuf::from("/Users/test/CorruptIndexLegacy2")));
        assert!(!paths.contains(&std::path::PathBuf::from("/Users/test/OneTimeImportOnly")));
    }
}
