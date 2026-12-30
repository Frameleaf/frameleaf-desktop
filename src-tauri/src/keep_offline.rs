//! FL-868: Keep offline. A person adds rules (these albums, a star rating and up, a date range)
//! and this computer keeps a real-file copy of the matching originals in a folder they choose.
//! The mirror only ever adds: it never deletes a copy or anything in the library on its own. A
//! copy that stops matching is listed under "No longer in your rules" until the person removes it.
//!
//! ponytail: there is no sync stream here. The rules are asked of the server's search again at
//! start, when they change and every 15 minutes, and the answer is compared with the local
//! record. Upgrade path: follow the server's sync stream and acknowledge it, so a change arrives
//! in seconds and a large library is not asked again in full.

use crate::{
    connection::SavedConnection,
    offline_albums::remote::{Access, Checksum, Library},
    DesktopState,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use reqwest::{Response, StatusCode};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{btree_map, BTreeMap, HashSet},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager, State, WebviewWindow};
use tokio::sync::Notify;
use uuid::Uuid;

const DIR: &str = "keep-offline";
const CONFIG: &str = "rules.json";
/// The most the server's search sends at once.
const PAGE: usize = 1000;
/// Copying stops before the disk it writes to is fuller than this.
const FULL_PERCENT: u128 = 95;
const REPLAN: Duration = Duration::from_secs(15 * 60);
/// How soon to look again when the server did not answer or a download broke off.
const RETRY: Duration = Duration::from_secs(60);
/// How soon to look again after a look made while the sign-in was unlocked with the PIN.
const UNLOCKED: Duration = Duration::from_secs(5 * 60);
/// How often the record is saved while copying; it is always saved when copying stops.
const SAVE_EVERY: Duration = Duration::from_secs(30);
/// How many bytes are written between looks at the disk's free space.
const DISK_CHECK: u64 = 16 << 20;

const STORE: &str = "keep_offline_unavailable";
const FOLDER: &str = "keep_offline_folder_unavailable";
const INVALID: &str = "keep_offline_rule_invalid";
const WRITE: &str = "keep_offline_write_failed";
const CHANGED: &str = "keep_offline_original_changed";
const DENIED: &str = "keep_offline_access_changed";
const REPLY: &str = "keep_offline_response_invalid";
const UNREACHABLE: &str = "keep_offline_library_unreachable";
const REMOVE: &str = "keep_offline_remove_failed";
const LISTED: &str = "keep_offline_leftovers_changed";
const BROKEN: &str = "keep_offline_record_unreadable";
const BACKED_UP: &str = "keep_offline_folder_backed_up";
/// The mirror's own folder inside the target for downloads in progress, one `<asset id>.part`
/// each: no copy's name can clash with one, and nothing else in the target is ever a part file.
const PARTIAL: &str = ".frameleaf-partial";

/// Where the download of `id` is kept until it is checked.
fn part_of(id: Uuid) -> PathBuf {
    Path::new(PARTIAL).join(format!("{id}.part"))
}

fn refused(access: Access) -> &'static str {
    match access {
        Access::Offline => UNREACHABLE,
        Access::Denied | Access::Elevated => DENIED,
        Access::Invalid => REPLY,
    }
}

// --------------------------------------------------------------------------- path overlap checks

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.to_string_lossy();
        if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.is_absolute() {
                    out.push(component.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_deepest_existing(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = Some(path);
    while let Some(current) = cursor {
        if let Ok(canonical) = std::fs::canonicalize(current) {
            let mut resolved = strip_verbatim_prefix(&canonical);
            for part in tail.into_iter().rev() {
                resolved.push(part);
            }
            return normalize_lexical(&resolved);
        }
        match current.components().next_back() {
            Some(Component::Normal(name)) => tail.push(name.to_os_string()),
            Some(Component::ParentDir) => tail.push(std::ffi::OsString::from("..")),
            Some(Component::CurDir) => {}
            _ => break,
        }
        cursor = current.parent();
    }
    normalize_lexical(&strip_verbatim_prefix(path))
}

/// Canonicalizes the deepest existing ancestor (resolving symlinks) while preserving `..` in
/// non-existent tails, then re-canonicalizes once if lexical normalization collapsed `..` back
/// onto an existing (possibly symlinked) directory.
fn normalize_path(path: &Path) -> PathBuf {
    let first = canonicalize_deepest_existing(path);
    canonicalize_deepest_existing(&first)
}

fn normalized_components(path: &Path, case_insensitive: bool) -> Vec<String> {
    normalize_path(path)
        .components()
        .map(|component| {
            let text = component.as_os_str().to_string_lossy();
            if case_insensitive {
                text.to_lowercase()
            } else {
                text.into_owned()
            }
        })
        .collect()
}

fn path_enclosed_by_with_case(inner: &Path, outer: &Path, case_insensitive: bool) -> bool {
    let inner = normalized_components(inner, case_insensitive);
    let outer = normalized_components(outer, case_insensitive);
    !outer.is_empty() && inner.len() >= outer.len() && inner[..outer.len()] == outer[..]
}

fn paths_overlap_with_case(a: &Path, b: &Path, case_insensitive: bool) -> bool {
    path_enclosed_by_with_case(a, b, case_insensitive)
        || path_enclosed_by_with_case(b, a, case_insensitive)
}

pub(crate) fn paths_overlap(a: &Path, b: &Path) -> bool {
    paths_overlap_with_case(a, b, cfg!(any(target_os = "macos", windows)))
}

fn validate_copies_folder_against(
    target: &Path,
    backed_up_roots: &[PathBuf],
    case_insensitive: bool,
) -> Result<(), &'static str> {
    if backed_up_roots
        .iter()
        .any(|root| paths_overlap_with_case(target, root, case_insensitive))
    {
        return Err(BACKED_UP);
    }
    Ok(())
}

fn backed_up_folders(_app: &AppHandle, saved: &SavedConnection) -> Vec<PathBuf> {
    let mut roots = crate::folder_watch::all_configured_paths(saved);
    let settings = crate::computer_backup::load_settings();
    let backup_configured = settings.enabled
        || settings.key_saved_at.is_some()
        || crate::computer_backup::link().ok().flatten().is_some();
    if backup_configured {
        roots.extend(
            settings
                .folders
                .into_iter()
                .filter(|folder| folder.on)
                .map(|folder| PathBuf::from(folder.path)),
        );
    }
    roots
}

fn configured_targets_in(base: &Path, fallback: Option<&Path>) -> Vec<PathBuf> {
    let root = base.join(DIR);
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut targets = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let Ok(config) = read::<Config>(&dir.join(CONFIG)) else {
            continue;
        };
        let Some(target) = config
            .target
            .as_ref()
            .map(PathBuf::from)
            .or_else(|| fallback.map(Path::to_path_buf))
        else {
            continue;
        };
        let has_manifest_items = read::<Manifest>(&manifest_path(&dir, &target))
            .map(|manifest| !manifest.items.is_empty())
            .unwrap_or(false);
        if config.target.is_some() || !config.rules.is_empty() || has_manifest_items {
            targets.push(target);
        }
    }
    targets
}

/// All configured Keep offline copies folders across libraries on this computer.
pub(crate) fn configured_targets(app: &AppHandle) -> Vec<PathBuf> {
    let Ok(base) = crate::import_base(app) else {
        return Vec::new();
    };
    let fallback = app
        .path()
        .picture_dir()
        .ok()
        .map(|pictures| pictures.join("Frameleaf Offline"));
    configured_targets_in(&base, fallback.as_deref())
}

/// True when `candidate` equals, encloses, or sits inside any configured Keep offline copies folder.
pub(crate) fn overlaps_configured_target(app: &AppHandle, candidate: &Path) -> bool {
    configured_targets(app)
        .iter()
        .any(|target| paths_overlap(target, candidate))
}

// --------------------------------------------------------------------------- rules

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AlbumRef {
    id: Uuid,
    name: String,
}

/// One row of the list. Every condition a rule sets must hold; the page makes rules of one kind
/// each (an album, a rating, a date range), as the approved mock shows them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct Rule {
    id: String,
    albums: Vec<AlbumRef>,
    min_rating: Option<u8>,
    /// The first and last day taken, as `YYYY-MM-DD` on the clock where the photo was taken.
    taken_after: Option<String>,
    taken_before: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Version {
    #[default]
    Original,
    Edited,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Config {
    rules: Vec<Rule>,
    include_videos: bool,
    version: Version,
    /// The folder the copies go to; none means `Pictures/Frameleaf Offline`.
    target: Option<String>,
    paused: bool,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            include_videos: true,
            version: Version::Original,
            target: None,
            paused: false,
        }
    }
}

fn valid_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    let number = |range: std::ops::Range<usize>| {
        value
            .get(range)
            .filter(|digits| digits.bytes().all(|digit| digit.is_ascii_digit()))
            .and_then(|digits| digits.parse::<u32>().ok())
    };
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && number(0..4).is_some()
        && number(5..7).is_some_and(|month| (1..=12).contains(&month))
        && number(8..10).is_some_and(|day| (1..=31).contains(&day))
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// "1 June" or "1 June 2026" from a checked `YYYY-MM-DD`.
fn spoken(date: &str, year: bool) -> String {
    let month = date[5..7].parse::<usize>().unwrap_or(1).clamp(1, 12);
    let day = date[8..10].trim_start_matches('0');
    match year {
        true => format!("{day} {} {}", MONTHS[month - 1], &date[..4]),
        false => format!("{day} {}", MONTHS[month - 1]),
    }
}

/// Server text with nothing a terminal or a file name could trip on.
fn clean(value: &str) -> String {
    value
        .chars()
        .filter(|char| !char.is_control())
        .take(256)
        .collect::<String>()
        .trim()
        .to_owned()
}

impl Rule {
    fn valid(&self) -> bool {
        let dates = [&self.taken_after, &self.taken_before];
        !self.id.is_empty()
            && self.id.len() <= 64
            && self
                .id
                .chars()
                .all(|char| char.is_ascii_alphanumeric() || char == '-')
            && self.albums.len() <= 50
            && self
                .albums
                .iter()
                .all(|album| !clean(&album.name).is_empty())
            && self.min_rating.is_none_or(|stars| (1..=5).contains(&stars))
            && dates
                .iter()
                .all(|date| date.as_deref().is_none_or(valid_date))
            && !matches!((&self.taken_after, &self.taken_before), (Some(from), Some(to)) if from > to)
            && (!self.albums.is_empty()
                || self.min_rating.is_some()
                || dates.iter().any(|date| date.is_some()))
    }

    fn kind(&self) -> &'static str {
        if !self.albums.is_empty() {
            "album"
        } else if self.min_rating.is_some() {
            "rating"
        } else {
            "dates"
        }
    }

    /// What the row says, and the folder name for a rule with no album.
    fn label(&self) -> String {
        let mut parts = Vec::new();
        match self.albums.as_slice() {
            [] => {}
            [album] => parts.push(format!("Album “{}”", album.name)),
            albums => parts.push(format!(
                "Albums {}",
                albums
                    .iter()
                    .map(|album| format!("“{}”", album.name))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
        match self.min_rating {
            Some(5) => parts.push("Rated 5 stars".to_owned()),
            Some(1) => parts.push("Rated 1 star and up".to_owned()),
            Some(stars) => parts.push(format!("Rated {stars} stars and up")),
            None => {}
        }
        match (&self.taken_after, &self.taken_before) {
            (Some(from), Some(to)) => parts.push(format!(
                "Taken {} to {}",
                spoken(from, from[..4] != to[..4]),
                spoken(to, true)
            )),
            (Some(from), None) => parts.push(format!("Taken from {}", spoken(from, true))),
            (None, Some(to)) => parts.push(format!("Taken up to {}", spoken(to, true))),
            (None, None) => {}
        }
        parts.join(", ")
    }
}

// --------------------------------------------------------------------------- what the server says

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Found {
    id: Uuid,
    owner_id: Option<String>,
    original_file_name: Option<String>,
    checksum: Option<String>,
    visibility: Option<String>,
    is_trashed: Option<bool>,
    #[serde(rename = "type")]
    kind: Option<String>,
    local_date_time: Option<String>,
    exif_info: Option<Exif>,
    /// Set for a file in an external library, whose checksum is of its path, not its bytes.
    library_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Exif {
    file_size_in_byte: Option<u64>,
    rating: Option<i64>,
}
#[derive(Deserialize)]
struct SearchReply {
    assets: SearchAssets,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SearchAssets {
    items: Vec<Found>,
    next_cursor: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AlbumRow {
    id: Uuid,
    album_name: String,
    asset_count: Option<u64>,
    is_locked: Option<bool>,
    kind: Option<String>,
}
/// An album the Add Rule sheet offers.
#[derive(Clone, Serialize)]
pub(crate) struct AlbumChoice {
    id: Uuid,
    name: String,
    items: u64,
}

/// What one matching photo or video needs to be copied.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Item {
    name: String,
    /// The day it was taken, or `undated`.
    date: String,
    checksum: String,
    size: u64,
    video: bool,
    /// From an external library: only its length can be checked.
    external: bool,
}

impl Found {
    /// Only this account's own ordinary photos and videos: never a Locked, hidden or trashed
    /// one, and never somebody else's, whatever the server sent.
    fn eligible(self, owner: &str, rule: &Rule, videos: bool) -> Option<(Uuid, Item)> {
        let video = match self.kind.as_deref() {
            Some("IMAGE") => false,
            Some("VIDEO") if videos => true,
            _ => return None,
        };
        if self.owner_id.as_deref() != Some(owner)
            || self.is_trashed != Some(false)
            || !matches!(self.visibility.as_deref(), Some("timeline" | "archive"))
        {
            return None;
        }
        let checksum = self.checksum?;
        if !STANDARD
            .decode(&checksum)
            .is_ok_and(|bytes| matches!(bytes.len(), 20 | 32))
        {
            return None;
        }
        let date = self
            .local_date_time
            .as_deref()
            .and_then(|value| value.get(..10))
            .filter(|value| valid_date(value));
        // The search already narrowed by rating and date; what it sent back is held to the rule
        // again, and a reply that doesn't say is not taken as a match.
        let rating = self.exif_info.as_ref().and_then(|exif| exif.rating);
        if rule
            .min_rating
            .is_some_and(|least| rating.is_none_or(|rating| rating < i64::from(least)))
        {
            return None;
        }
        let dated = rule.taken_after.is_some() || rule.taken_before.is_some();
        if dated
            && date.is_none_or(|date| {
                rule.taken_after.as_deref().is_some_and(|from| date < from)
                    || rule.taken_before.as_deref().is_some_and(|to| date > to)
            })
        {
            return None;
        }
        Some((
            self.id,
            Item {
                name: clean(&self.original_file_name?),
                date: date.unwrap_or("undated").to_owned(),
                checksum,
                size: self
                    .exif_info
                    .and_then(|exif| exif.file_size_in_byte)
                    .unwrap_or(0),
                video,
                external: self.library_id.is_some(),
            },
        ))
    }
}

/// The search for one rule, in one album when the rule names albums.
fn search_body(
    rule: &Rule,
    album: Option<Uuid>,
    videos: bool,
    cursor: Option<&str>,
) -> serde_json::Value {
    use serde_json::json;
    let mut filter = serde_json::Map::new();
    filter.insert(
        "visibility".into(),
        json!({ "in": ["timeline", "archive"] }),
    );
    filter.insert("trashedAt".into(), json!({ "eq": null }));
    filter.insert(
        "type".into(),
        match videos {
            true => json!({ "in": ["IMAGE", "VIDEO"] }),
            false => json!({ "eq": "IMAGE" }),
        },
    );
    if let Some(album) = album {
        filter.insert("albumIds".into(), json!({ "any": [album] }));
    }
    if let Some(stars) = rule.min_rating {
        filter.insert("rating".into(), json!({ "gte": stars }));
    }
    let mut taken = serde_json::Map::new();
    if let Some(from) = &rule.taken_after {
        taken.insert("gte".into(), format!("{from}T00:00:00.000Z").into());
    }
    if let Some(to) = &rule.taken_before {
        taken.insert("lte".into(), format!("{to}T23:59:59.999Z").into());
    }
    if !taken.is_empty() {
        filter.insert("localDateTime".into(), taken.into());
    }
    let mut body = json!({
        "filter": filter,
        "withExif": true,
        "size": PAGE,
        "orderBy": { "field": "fileCreatedAt", "direction": "asc" },
    });
    if let Some(cursor) = cursor {
        body["cursor"] = cursor.into();
    }
    body
}

async fn album_list(library: &Library<'_>) -> Result<(Vec<AlbumChoice>, HashSet<Uuid>), Access> {
    let rows: Vec<AlbumRow> = library.fetch("api/albums?isOwned=true", None).await?;
    let mut choices = Vec::new();
    let mut locked = HashSet::new();
    for row in rows {
        if row.is_locked == Some(true) {
            locked.insert(row.id);
            continue;
        }
        if row.kind.as_deref().is_none_or(|kind| kind == "album") {
            choices.push(AlbumChoice {
                id: row.id,
                name: clean(&row.album_name),
                items: row.asset_count.unwrap_or(0),
            });
        }
    }
    Ok((choices, locked))
}

/// A photo or video the rules want, where its copy goes and which rules want it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Wanted {
    item: Item,
    /// The album, or the rule's own words when it names no album: the folder the copy goes in.
    source: String,
    album: bool,
    rules: Vec<String>,
}

#[derive(Default)]
struct Plan {
    items: BTreeMap<Uuid, Wanted>,
    /// How many photos and videos each rule matches, and their bytes.
    stats: BTreeMap<String, (u64, u64)>,
    /// Owned album ids the server explicitly reported as Locked.
    locked_albums: HashSet<Uuid>,
}
impl Plan {
    /// A photo that matches several rules is kept once, in the first rule's folder.
    fn add(&mut self, rule: &str, source: &str, album: bool, id: Uuid, item: Item) {
        let stats = self.stats.entry(rule.to_owned()).or_default();
        match self.items.entry(id) {
            btree_map::Entry::Occupied(mut kept) => {
                let kept = kept.get_mut();
                if kept.rules.iter().any(|known| known == rule) {
                    return;
                }
                kept.rules.push(rule.to_owned());
                stats.0 += 1;
                stats.1 += kept.item.size;
            }
            btree_map::Entry::Vacant(slot) => {
                stats.0 += 1;
                stats.1 += item.size;
                slot.insert(Wanted {
                    item,
                    source: source.to_owned(),
                    album,
                    rules: vec![rule.to_owned()],
                });
            }
        }
    }
}

/// Asks the server which of this person's photos and videos each rule matches, a page at a time
/// until the server has no more: an album of thousands is read in full.
async fn plan(library: &Library<'_>, config: &Config) -> Result<Plan, Access> {
    let mut plan = Plan::default();
    let (albums, locked_albums) = match config.rules.iter().any(|rule| !rule.albums.is_empty()) {
        true => album_list(library).await?,
        false => (Vec::new(), HashSet::new()),
    };
    plan.locked_albums = locked_albums;
    for rule in &config.rules {
        plan.stats.entry(rule.id.clone()).or_default();
        let label = rule.label();
        // An album that is gone or no longer shared matches nothing; its copies become leftovers.
        let scopes: Vec<Option<&AlbumChoice>> = match rule.albums.is_empty() {
            true => vec![None],
            false => rule
                .albums
                .iter()
                .filter_map(|wanted| albums.iter().find(|album| album.id == wanted.id))
                .map(Some)
                .collect(),
        };
        for album in scopes {
            let source = album.map_or(label.as_str(), |album| album.name.as_str());
            let mut cursor: Option<String> = None;
            let mut seen = HashSet::new();
            loop {
                let body = search_body(
                    rule,
                    album.map(|album| album.id),
                    config.include_videos,
                    cursor.as_deref(),
                );
                let reply: SearchReply = library.fetch("api/search/metadata", Some(&body)).await?;
                for found in reply.assets.items {
                    if let Some((id, item)) =
                        found.eligible(library.account(), rule, config.include_videos)
                    {
                        plan.add(&rule.id, source, album.is_some(), id, item);
                    }
                }
                match reply.assets.next_cursor {
                    None => break,
                    Some(next) if seen.insert(next.clone()) => cursor = Some(next),
                    // A page asked for again would loop for ever or end the list early: an answer
                    // like that is not trusted, and nothing is planned from it.
                    Some(_) => return Err(Access::Invalid),
                }
            }
        }
    }
    Ok(plan)
}

// --------------------------------------------------------------------------- names on disk

/// One path component that is safe on every system this app runs on: no separators, no
/// characters Windows refuses, no reserved device name, not `.` or `..`, and at most `limit`
/// bytes of UTF-8 (file systems count bytes), cut between characters.
fn safe_name(value: &str, fallback: &str, limit: usize) -> String {
    let replaced: String = value
        .chars()
        .map(|char| match char {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            char if char.is_control() => '_',
            char => char,
        })
        .collect();
    let mut name = replaced.trim().trim_end_matches(['.', ' ']).to_owned();
    if name.len() > limit {
        let extension = name
            .rfind('.')
            .map(|dot| name[dot..].to_owned())
            .filter(|extension| extension.len() <= 16)
            .unwrap_or_default();
        let stem = &name[..name.len() - extension.len()];
        let mut keep = limit.saturating_sub(extension.len()).min(stem.len());
        while !stem.is_char_boundary(keep) {
            keep -= 1;
        }
        name = format!("{}{extension}", stem[..keep].trim_end_matches(['.', ' ']));
    }
    if name.is_empty() {
        return fallback.to_owned();
    }
    let device = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();
    let reserved = matches!(device.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (device.len() == 4
            && (device.starts_with("COM") || device.starts_with("LPT"))
            && device.ends_with(|char: char| char.is_ascii_digit() && char != '0'));
    match reserved {
        true => format!("_{name}"),
        false => name,
    }
}

/// A manifest path (`folder/file`) as a path under the target folder.
fn rel(path: &str) -> PathBuf {
    path.split('/').collect()
}

/// `<folder>/<YYYY-MM-DD> <original file name>`, with a piece of the photo's id when that name
/// is already in use: by another copy, or by a file the mirror did not write.
fn place(
    folder: &str,
    item: &Item,
    id: Uuid,
    taken: &mut HashSet<String>,
    exists: &dyn Fn(&str) -> bool,
) -> String {
    // 200 bytes in all: the date (11), the name, and the longest id piece (35).
    let file = format!("{} {}", item.date, safe_name(&item.name, "untitled", 154));
    let (stem, extension) = match file.rfind('.') {
        Some(dot) if dot > 0 && file.len() - dot <= 17 => file.split_at(dot),
        _ => (file.as_str(), ""),
    };
    let id = id.simple().to_string();
    let suffixes = [
        String::new(),
        format!(" ({})", &id[..8]),
        format!(" ({id})"),
        // Somebody's files hold every one of those names: a fresh one cannot clash.
        format!(" ({})", Uuid::new_v4().simple()),
    ];
    let mut path = String::new();
    for suffix in suffixes {
        path = format!("{folder}/{stem}{suffix}{extension}");
        if !taken.contains(&path.to_lowercase()) && !exists(&path) {
            break;
        }
    }
    taken.insert(path.to_lowercase());
    path
}

// --------------------------------------------------------------------------- the local record

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Reason {
    /// The rule that kept it was removed.
    Rule,
    /// Videos were turned off.
    Videos,
    /// It no longer matches its rule: taken out of the album, re-rated, re-dated.
    Left,
    /// It was deleted from the library.
    Deleted,
    /// Confirmed Locked or hidden in the library (isLocked, hidden visibility, 403, or Locked album).
    Locked,
    /// Withheld by the server with HTTP 400 (non-disclosure response for Locked, rule-hidden, or
    /// permanently removed items); stays listed for manual removal.
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    /// `folder/file` under the target folder.
    path: String,
    size: u64,
    /// The rules that matched it when it was last seen.
    rules: Vec<String>,
    /// The file is complete, checked against the server's checksum and in place.
    verified: bool,
    #[serde(default)]
    video: bool,
    /// The album or rule its folder is named after.
    source: String,
    #[serde(default)]
    album: bool,
    /// Why it is under "No longer in your rules". Its file stays until the person removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    leftover: Option<Reason>,
    /// The server's name for the version a part file holds (its ETag or Last-Modified), for a
    /// copy only its length can check: it is carried on only from that same version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    validator: Option<String>,
    /// Names this one placing of the file, so a copy placed again at the same path is told apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    copy: Option<Uuid>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Manifest {
    items: BTreeMap<Uuid, Entry>,
}

#[derive(Default)]
struct Merged {
    /// Copies whose rules still exist but no longer match them: the server says why.
    orphans: Vec<Uuid>,
    /// Never-finished copies nothing wants any more; their part files go.
    dropped: Vec<Uuid>,
}

/// Brings the record in line with what the rules match now. Nothing is deleted here: a finished
/// copy that is no longer wanted becomes a leftover and keeps its file.
fn merge(
    manifest: &mut Manifest,
    plan: &Plan,
    config: &Config,
    exists: &dyn Fn(&str) -> bool,
) -> Merged {
    let mut taken: HashSet<String> = manifest
        .items
        .values()
        .map(|entry| entry.path.to_lowercase())
        .collect();
    for (id, wanted) in &plan.items {
        match manifest.items.get_mut(id) {
            Some(entry) => {
                entry.rules = wanted.rules.clone();
                entry.leftover = None;
                // A copy the person moved or deleted by hand is wanted again, so it is copied again.
                if entry.verified && !exists(&entry.path) {
                    entry.verified = false;
                }
                if !entry.verified {
                    entry.size = wanted.item.size;
                }
            }
            None => {
                let mut folder = safe_name(&wanted.source, "Untitled", 80);
                // An album named like the mirror's own folder still gets a folder of its own.
                if folder.eq_ignore_ascii_case(PARTIAL) {
                    folder = format!("_{folder}");
                }
                // A file already at the name may be this copy (a record lost or started afresh):
                // the copying checks it and takes it, or moves aside.
                let path = place(&folder, &wanted.item, *id, &mut taken, &|_: &str| false);
                manifest.items.insert(
                    *id,
                    Entry {
                        path,
                        size: wanted.item.size,
                        rules: wanted.rules.clone(),
                        verified: false,
                        video: wanted.item.video,
                        source: wanted.source.clone(),
                        album: wanted.album,
                        leftover: None,
                        validator: None,
                        copy: None,
                    },
                );
            }
        }
    }
    let rules: BTreeMap<&str, &Rule> = config
        .rules
        .iter()
        .map(|rule| (rule.id.as_str(), rule))
        .collect();
    let mut merged = Merged::default();
    manifest.items.retain(|id, entry| {
        if plan.items.contains_key(id) {
            return true;
        }
        if !entry.verified {
            merged.dropped.push(*id);
            return false;
        }
        if !exists(&entry.path) {
            // The person already removed this copy themselves.
            return false;
        }
        if entry.leftover.is_none() {
            let active_rules: Vec<&Rule> = entry
                .rules
                .iter()
                .filter_map(|id| rules.get(id.as_str()).copied())
                .collect();
            if entry.video && !config.include_videos {
                entry.leftover = Some(Reason::Videos);
            } else if active_rules.is_empty() {
                entry.leftover = Some(Reason::Rule);
            } else if !plan.locked_albums.is_empty()
                && active_rules.iter().all(|rule| {
                    !rule.albums.is_empty()
                        && rule
                            .albums
                            .iter()
                            .all(|album| plan.locked_albums.contains(&album.id))
                })
            {
                entry.leftover = Some(Reason::Locked);
            } else {
                merged.orphans.push(*id);
            }
        }
        true
    });
    merged
}

/// Why a copy no longer matches a rule that still exists. `None` when the server can't say now.
async fn why_gone(library: &Library<'_>, id: Uuid) -> Option<Reason> {
    match library.look(&format!("api/assets/{id}")).await {
        Ok((StatusCode::OK, Some(seen))) if seen["isTrashed"] == true => Some(Reason::Deleted),
        Ok((StatusCode::OK, Some(seen))) if seen["isTrashed"] == false => {
            let locked_or_hidden = seen["isLocked"] == true
                || !matches!(seen["visibility"].as_str(), Some("timeline" | "archive"))
                || seen["ownerId"]
                    .as_str()
                    .is_some_and(|owner| owner != library.account());
            Some(if locked_or_hidden {
                Reason::Locked
            } else {
                Reason::Left
            })
        }
        // Only "not found" / "gone" definitively means deleted from the library.
        Ok((StatusCode::NOT_FOUND | StatusCode::GONE, _)) => Some(Reason::Deleted),
        // Explicitly forbidden (not owner / hidden).
        Ok((StatusCode::FORBIDDEN, _)) => Some(Reason::Locked),
        // HTTP 400 is the server's non-disclosure response for BOTH Locked/rule-hidden items and
        // permanently deleted items; never mislabel permanently deleted items as definitively Locked.
        Ok((StatusCode::BAD_REQUEST, _)) => Some(Reason::Unavailable),
        // The server can't say now, or said it in a way that can't be read: it is asked again at
        // the next look.
        _ => None,
    }
}

const MAX_ORPHAN_PROBES: usize = 200;

/// Orders orphan ids so at least one representative per distinct source is probed first, preventing
/// one large rule from starving another album's probe budget.
fn prioritize_orphans(orphans: &[Uuid], manifest: &Manifest) -> Vec<Uuid> {
    let mut seen_sources = HashSet::new();
    let mut first_per_source = Vec::new();
    let mut rest = Vec::new();
    for &id in orphans {
        let source = manifest
            .items
            .get(&id)
            .map(|entry| entry.source.as_str())
            .unwrap_or("");
        if seen_sources.insert(source) {
            first_per_source.push(id);
        } else {
            rest.push(id);
        }
    }
    first_per_source.extend(rest);
    first_per_source
}

/// For orphans past `MAX_ORPHAN_PROBES`, infer from reasons observed for the same source rather
/// than blindly stamping `Reason::Left` (which would mislabel >200 copies from a Locked album).
fn fallback_orphan_reason(probed: &[Reason]) -> Reason {
    if probed.is_empty() {
        return Reason::Left;
    }
    if probed.iter().all(|reason| *reason == probed[0]) {
        return probed[0];
    }
    if probed.contains(&Reason::Left) {
        return Reason::Left;
    }
    Reason::Unavailable
}

/// A record path the mirror wrote: exactly `folder/file`, each one plain name.
fn contained(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts.len() == 2
        && !parts[0].eq_ignore_ascii_case(PARTIAL)
        && parts.iter().all(|part| {
            !part.is_empty()
                && !matches!(*part, "." | "..")
                && !part.contains(['\\', ':'])
                && part.as_bytes().iter().all(|byte| *byte >= 0x20)
        })
}

/// The leftover copies, as the page lists them: id, path and size.
fn leftover_list(manifest: &Manifest) -> Vec<(Uuid, String, u64)> {
    manifest
        .items
        .iter()
        .filter(|(_, entry)| entry.leftover.is_some())
        .map(|(id, entry)| (*id, entry.path.clone(), entry.size))
        .collect()
}

/// Names the list of leftovers exactly as the page shows it: the folder, and each copy's photo,
/// path, size and placing. "Remove Copies" removes only that list, never one that changed since.
fn leftover_key(manifest: &Manifest, target: &Path) -> String {
    let mut key = Sha256::new();
    key.update(target.to_string_lossy().as_bytes());
    key.update([0]);
    for (id, entry) in &manifest.items {
        if entry.leftover.is_none() {
            continue;
        }
        key.update(id.as_bytes());
        key.update(entry.path.as_bytes());
        key.update([0]);
        key.update(entry.size.to_be_bytes());
        key.update(entry.copy.map_or([0; 16], |copy| *copy.as_bytes()));
    }
    format!("{:x}", key.finalize())
}

/// "Remove These Files…": the listed leftover copies go to the Bin, and nothing else does. Only
/// files the record names, only plain files in a plain folder inside the target folder (`dir`,
/// which cannot be led outside it, checks that first), and only while each is still the size
/// the copy was: a different file saved there since is somebody's own, and stays. Returns the
/// copies the record can let go of, and how many could not be removed.
fn remove_leftovers(
    dir: &Dir,
    target: &Path,
    list: &[(Uuid, String, u64)],
    to_bin: &dyn Fn(&Path) -> bool,
) -> (Vec<(Uuid, String)>, usize) {
    let mut gone = Vec::new();
    let mut failed = 0;
    for (id, path, size) in list {
        let Some((folder, file)) = path.split_once('/').filter(|_| contained(path)) else {
            failed += 1;
            continue;
        };
        let plain_folder = dir
            .symlink_metadata(folder)
            .is_ok_and(|meta| meta.file_type().is_dir());
        let plain_file = |meta: &cap_std::fs::Metadata| plain_folder && meta.file_type().is_file();
        match dir.symlink_metadata(rel(path)) {
            Err(error) if error.kind() == ErrorKind::NotFound => gone.push((*id, path.clone())),
            Ok(meta) if plain_file(&meta) && meta.len() != *size => gone.push((*id, path.clone())),
            Ok(meta) if plain_file(&meta) && to_bin(&target.join(folder).join(file)) => {
                gone.push((*id, path.clone()))
            }
            _ => failed += 1,
        }
    }
    (gone, failed)
}

/// Moves a file to the Bin (the Recycle Bin on Windows), where the person can still get it back.
#[cfg(target_os = "macos")]
fn move_to_bin(path: &Path) -> bool {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    extern "C" {
        fn frameleaf_move_to_trash(path: *const std::ffi::c_char) -> bool;
    }
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { frameleaf_move_to_trash(path.as_ptr()) }
}

#[cfg(windows)]
fn move_to_bin(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::{
        SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
        FOF_WANTNUKEWARNING, FO_DELETE, SHFILEOPSTRUCTW,
    };
    // A list of paths, so it ends in two zeros.
    let from: Vec<u16> = path.as_os_str().encode_wide().chain([0, 0]).collect();
    let mut operation: SHFILEOPSTRUCTW = unsafe { std::mem::zeroed() };
    operation.wFunc = FO_DELETE as _;
    operation.pFrom = from.as_ptr();
    // On a drive with no Recycle Bin the system would delete it for good: it asks first instead,
    // and a "no" leaves the copy listed.
    operation.fFlags =
        (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_WANTNUKEWARNING | FOF_NOERRORUI | FOF_SILENT)
            as _;
    unsafe { SHFileOperationW(&mut operation) == 0 && operation.fAnyOperationsAborted == 0 }
}

/// ponytail: the desktop's own `gio trash`. A Linux desktop without gio keeps the copies and the
/// page says they couldn't be removed; add the freedesktop.org trash layout if that comes up.
#[cfg(all(unix, not(target_os = "macos")))]
fn move_to_bin(path: &Path) -> bool {
    std::process::Command::new("gio")
        .arg("trash")
        .arg("--")
        .arg(path)
        .status()
        .is_ok_and(|status| status.success())
}

/// Whether `bytes` more may be written to a disk with `free` of `total` bytes left: it has to
/// fit, and the disk must not end up more than 95% full.
fn room(free: u64, total: u64, bytes: u64) -> bool {
    if bytes > free {
        return false;
    }
    let used = u128::from(total.saturating_sub(free - bytes));
    total == 0 || used * 100 <= u128::from(total) * FULL_PERCENT
}

// --------------------------------------------------------------------------- state

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Idle,
    Checking,
    Copying,
    Away,
    Full,
}

#[derive(Default)]
struct Live {
    phase: Phase,
    /// The server has answered for the rules as they are now.
    planned: bool,
    stats: BTreeMap<String, (u64, u64)>,
    /// Bytes on disk of the copy in progress.
    part: u64,
    /// When this run of copying began, and the bytes received since.
    since: Option<(Instant, u64)>,
    /// Why the last copy that failed did.
    code: Option<String>,
}

struct Shared {
    /// This library's rules and records.
    root: PathBuf,
    /// `Pictures/Frameleaf Offline`.
    fallback: PathBuf,
    config: Config,
    manifest: Manifest,
    live: Live,
}

fn read<T: DeserializeOwned + Default>(path: &Path) -> Result<T, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| STORE.into()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(T::default()),
        Err(_) => Err(STORE.into()),
    }
}

/// A record of copies that can't be read is kept aside under a name of its own ending in
/// `.broken`, and the mirror starts afresh: copies already on disk are found again by their
/// checksum as it copies. If it can't be kept aside, nothing starts afresh over it.
fn read_record(path: &Path) -> Result<Manifest, String> {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(manifest) => Ok(manifest),
            Err(_) => {
                let aside = path.with_extension(format!("{}.broken", Uuid::new_v4().simple()));
                std::fs::rename(path, aside).map_err(|_| BROKEN)?;
                Ok(Manifest::default())
            }
        },
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Manifest::default()),
        Err(_) => Err(STORE.into()),
    }
}

/// Written beside the file, flushed to the disk and moved over it, so a quit or a power cut
/// mid-write leaves the old record whole.
fn write(path: &Path, value: &impl Serialize) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|_| STORE)?;
    let draft = path.with_extension("new");
    let saved = (|| {
        let mut file = std::fs::File::create(&draft)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&draft, path)?;
        // The move itself, where the system lets a folder be flushed.
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            let _ = std::fs::File::open(parent).and_then(|folder| folder.sync_all());
        }
        Ok::<_, std::io::Error>(())
    })();
    saved.map_err(|_| STORE.into())
}

/// Where the record of copies in `target` is kept.
fn manifest_path(root: &Path, target: &Path) -> PathBuf {
    let digest = Sha256::digest(target.to_string_lossy().as_bytes());
    let name: String = digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    root.join(format!("copies-{name}.json"))
}

impl Shared {
    fn load(root: PathBuf, fallback: PathBuf) -> Result<Self, String> {
        let config: Config = read(&root.join(CONFIG))?;
        let mut shared = Self {
            root,
            fallback,
            config,
            manifest: Manifest::default(),
            live: Live::default(),
        };
        shared.manifest = read_record(&shared.manifest_file())?;
        Ok(shared)
    }

    fn target(&self) -> PathBuf {
        self.config
            .target
            .as_ref()
            .map_or_else(|| self.fallback.clone(), PathBuf::from)
    }

    /// Each target folder has its own record, so choosing an earlier folder again finds the
    /// copies already there.
    fn manifest_file(&self) -> PathBuf {
        manifest_path(&self.root, &self.target())
    }

    fn save_manifest(&self) -> Result<(), String> {
        write(&self.manifest_file(), &self.manifest)
    }
}

/// What the page and the mirror share for the library in use.
#[derive(Clone)]
struct Handle {
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    /// True while leftover files are being moved to the Bin; pauses the mirror and blocks changes.
    removing: Arc<AtomicBool>,
    remove_lock: Arc<tokio::sync::Mutex<()>>,
    /// Goes up whenever the rules, the options or the folder change, so a copy in progress
    /// stops and the rules are asked again.
    generation: Arc<AtomicU64>,
    wake: Arc<Notify>,
}
impl Handle {
    fn new(shared: Shared) -> Self {
        Self {
            shared: Arc::new(Mutex::new(shared)),
            stop: Arc::default(),
            removing: Arc::default(),
            remove_lock: Arc::new(tokio::sync::Mutex::new(())),
            generation: Arc::default(),
            wake: Arc::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The mirror should stop what it is doing: sign-out, leftover removal, or a change made since `generation`.
    fn interrupted(&self, generation: u64) -> bool {
        self.stop.load(Ordering::Acquire)
            || self.removing.load(Ordering::Acquire)
            || self.generation.load(Ordering::Acquire) != generation
    }

    /// Applies a change the person made to a copy of the settings, saves it, and only then puts
    /// it in use (with the record of another folder, when `apply` returns one) and has the
    /// mirror start over. A change that can't be saved changes nothing.
    fn change(
        &self,
        apply: impl FnOnce(&Shared, &mut Config) -> Result<Option<Manifest>, String>,
        then: impl FnOnce(&mut Live),
    ) -> Result<(), String> {
        let mut shared = self.lock();
        if self.removing.load(Ordering::Acquire) {
            return Err(REMOVE.into());
        }
        let mut config = shared.config.clone();
        let manifest = apply(&shared, &mut config)?;
        write(&shared.root.join(CONFIG), &config)?;
        shared.config = config;
        if let Some(manifest) = manifest {
            shared.manifest = manifest;
        }
        shared.live.code = None;
        then(&mut shared.live);
        self.generation.fetch_add(1, Ordering::AcqRel);
        drop(shared);
        self.wake.notify_one();
        Ok(())
    }
}

// --------------------------------------------------------------------------- what the page shows

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RuleView {
    #[serde(flatten)]
    rule: Rule,
    kind: &'static str,
    label: String,
    /// Unknown until the server has answered for this rule.
    items: Option<u64>,
    bytes: Option<u64>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LeftoverView {
    reason: Reason,
    source: String,
    album: bool,
    /// The folder "Show in Finder" opens; none for deleted photos, which can be in any folder.
    folder: Option<String>,
    items: u64,
    bytes: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Status {
    /// off | checking | ready | filling | paused | nospace | away
    state: &'static str,
    rules: Vec<RuleView>,
    include_videos: bool,
    version: Version,
    target: String,
    disk: String,
    /// What the rules need in all, each photo counted once.
    items: u64,
    bytes: u64,
    video_bytes: u64,
    copied_items: u64,
    copied_bytes: u64,
    free: Option<u64>,
    total: Option<u64>,
    seconds_left: Option<u64>,
    leftovers: Vec<LeftoverView>,
    /// Sent back with "Remove Copies", so only the list the person saw is removed.
    leftover_key: String,
    code: Option<String>,
}

fn status(shared: &Shared, disk: Option<(u64, u64)>, target: String, disk_name: String) -> Status {
    let mut view = Status {
        state: "ready",
        rules: shared
            .config
            .rules
            .iter()
            .map(|rule| {
                let stats = shared
                    .live
                    .stats
                    .get(&rule.id)
                    .filter(|_| shared.live.planned);
                RuleView {
                    kind: rule.kind(),
                    label: rule.label(),
                    items: stats.map(|stats| stats.0),
                    bytes: stats.map(|stats| stats.1),
                    rule: rule.clone(),
                }
            })
            .collect(),
        include_videos: shared.config.include_videos,
        version: shared.config.version,
        target,
        disk: disk_name,
        items: 0,
        bytes: 0,
        video_bytes: 0,
        copied_items: 0,
        copied_bytes: 0,
        free: disk.map(|disk| disk.0),
        total: disk.map(|disk| disk.1),
        seconds_left: None,
        leftovers: Vec::new(),
        leftover_key: leftover_key(&shared.manifest, &shared.target()),
        code: shared.live.code.clone(),
    };
    let mut leftovers: BTreeMap<(Reason, bool, &str), LeftoverView> = BTreeMap::new();
    for entry in shared.manifest.items.values() {
        if let Some(reason) = entry.leftover {
            // Deleted photos are one row; the others say which album or rule they came from.
            let source = match reason {
                Reason::Deleted => "",
                _ => entry.source.as_str(),
            };
            let row = leftovers
                .entry((reason, entry.album, source))
                .or_insert_with(|| LeftoverView {
                    reason,
                    source: source.to_owned(),
                    album: entry.album,
                    folder: match reason {
                        Reason::Deleted => None,
                        _ => entry.path.split('/').next().map(str::to_owned),
                    },
                    items: 0,
                    bytes: 0,
                });
            row.items += 1;
            row.bytes += entry.size;
            continue;
        }
        view.items += 1;
        view.bytes += entry.size;
        if entry.video {
            view.video_bytes += entry.size;
        }
        if entry.verified {
            view.copied_items += 1;
            view.copied_bytes += entry.size;
        }
    }
    view.leftovers = leftovers.into_values().collect();
    let copying = shared.live.phase == Phase::Copying;
    if copying {
        view.copied_bytes = (view.copied_bytes + shared.live.part).min(view.bytes);
        if let Some((since, received)) = shared.live.since {
            let seconds = since.elapsed().as_secs();
            if seconds >= 5 && received > 0 {
                let left = u128::from(view.bytes - view.copied_bytes);
                view.seconds_left =
                    u64::try_from(left * u128::from(seconds) / u128::from(received)).ok();
            }
        }
    }
    view.state = if shared.config.rules.is_empty() {
        "off"
    } else if shared.config.paused {
        "paused"
    } else {
        match shared.live.phase {
            Phase::Away => "away",
            Phase::Full => "nospace",
            Phase::Copying => "filling",
            _ if !shared.live.planned => "checking",
            _ => "ready",
        }
    };
    view
}

/// The nearest folder that exists, for reading the disk of a target not made yet.
fn nearest(path: &Path) -> Option<&Path> {
    path.ancestors().find(|ancestor| ancestor.is_dir())
}

fn disk_of(target: &Path) -> Option<(u64, u64)> {
    let dir = Dir::open_ambient_dir(nearest(target)?, ambient_authority()).ok()?;
    crate::copy_source::disk_space(&dir).ok()
}

/// The disk by the name people see.
fn disk_name(target: &Path) -> String {
    if let Some(name) = crate::folder_watch::drive_name(&target.to_string_lossy()) {
        return name;
    }
    // The startup disk is listed in /Volumes as a link to `/`.
    #[cfg(target_os = "macos")]
    if let Some(name) = std::fs::read_dir("/Volumes").ok().and_then(|entries| {
        entries
            .flatten()
            .find(|entry| std::fs::read_link(entry.path()).is_ok_and(|to| to == Path::new("/")))
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
    }) {
        return name;
    }
    // ponytail: the startup disk's usual name where the system is not asked for the real one;
    // read the volume label if a renamed disk ever confuses someone.
    if cfg!(windows) {
        "Local Disk (C:)".into()
    } else if cfg!(target_os = "macos") {
        "Macintosh HD".into()
    } else {
        "This computer".into()
    }
}

fn snapshot(app: &AppHandle, handle: &Handle) -> Status {
    let target = handle.lock().target();
    let disk = disk_of(&target);
    let shown = match app.path().home_dir() {
        Ok(home) if !cfg!(windows) => target
            .strip_prefix(&home)
            .map(|rest| format!("~/{}", rest.display()))
            .unwrap_or_else(|_| target.display().to_string()),
        _ => target.display().to_string(),
    };
    status(&handle.lock(), disk, shown, disk_name(&target))
}

// --------------------------------------------------------------------------- copying

/// Why a copy did not finish.
enum Halt {
    /// The server can't be reached: everything copied stays, and copying carries on later.
    Away,
    /// The download broke off: what arrived is kept and it carries on from there soon.
    Soon,
    /// Sign-out, pause or a change to the rules.
    Stopped,
    /// This one file could not be copied; the rest carry on.
    Skip(&'static str),
    /// The disk reached 95% full while it was written.
    Full,
}

/// Where a ranged reply starts and how long the whole file is: `bytes 5-9/10`.
fn content_range(response: &Response) -> Option<(u64, Option<u64>)> {
    let value = response
        .headers()
        .get(reqwest::header::CONTENT_RANGE)?
        .to_str()
        .ok()?;
    let (range, total) = value.strip_prefix("bytes ")?.split_once('/')?;
    Some((range.split_once('-')?.0.parse().ok()?, total.parse().ok()))
}

/// Runs the bytes of a file under `dir` through `checksum`, off the async threads.
async fn hash_file(dir: &Dir, path: PathBuf, mut checksum: Checksum) -> Option<Checksum> {
    let dir = dir.try_clone().ok()?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut file = dir.open(&path).ok()?;
        let mut buffer = vec![0u8; 1 << 20];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => return Some(checksum),
                Ok(read) => checksum.update(&buffer[..read]),
                Err(_) => return None,
            }
        }
    })
    .await
    .ok()?
}

struct Download<'a> {
    library: &'a Library<'a>,
    dir: &'a Dir,
    handle: &'a Handle,
    generation: u64,
    /// Ask the server for the edited version.
    edited: bool,
}

impl Download<'_> {
    /// Downloads one original to its part file, carrying on from the bytes already there, and
    /// checks the finished file against the server's checksum. Returns its length.
    async fn fetch(
        &self,
        id: Uuid,
        path: &str,
        item: &Item,
        progress: &mut (dyn FnMut(u64) + Send),
    ) -> Result<u64, Halt> {
        let dir = self.dir;
        let part = part_of(id);
        // Its own folder and the copy's, on the same disk, so the finished file is moved into
        // place without being copied again.
        dir.create_dir_all(PARTIAL)
            .and_then(|_| match rel(path).parent() {
                Some(folder) => dir.create_dir_all(folder),
                None => Ok(()),
            })
            .map_err(|_| Halt::Skip(WRITE))?;
        // The edited version has no checksum the server reports, and an external library's
        // checksum is of the file's path: for those only the length is checked.
        let loose = self.edited || item.external;
        let validator = match loose {
            true => self
                .handle
                .lock()
                .manifest
                .items
                .get(&id)
                .and_then(|entry| entry.validator.clone()),
            false => None,
        };
        let mut offset = match dir.symlink_metadata(&part) {
            Ok(meta) if meta.is_file() => meta.len(),
            Ok(_) => return Err(Halt::Skip(WRITE)),
            Err(_) => 0,
        };
        // Such a copy carries on only from the same version of the file, as the server names it.
        if loose && validator.is_none() {
            offset = 0;
        }
        let fresh = || match loose {
            true => Ok(None),
            false => Checksum::new(&item.checksum)
                .map(Some)
                .ok_or(Halt::Skip(CHANGED)),
        };
        let mut hash = fresh()?;
        if offset > 0 {
            if let Some(started) = hash.take() {
                hash = Some(
                    hash_file(dir, part.clone(), started)
                        .await
                        .ok_or(Halt::Skip(WRITE))?,
                );
            }
        }
        let mut response = self
            .library
            .ranged(
                &format!("api/assets/{id}/original"),
                &[("edited", if self.edited { "true" } else { "false" })],
                offset,
                validator.as_deref(),
            )
            .await
            .map_err(|access| match access {
                Access::Offline => Halt::Away,
                other => Halt::Skip(refused(other)),
            })?;
        let mut options = OpenOptions::new();
        let expected = match response.status() {
            StatusCode::PARTIAL_CONTENT => match content_range(&response) {
                Some((start, total)) if start == offset => {
                    options.append(true);
                    total
                }
                _ => {
                    let _ = dir.remove_file(&part);
                    return Err(Halt::Skip(CHANGED));
                }
            },
            StatusCode::RANGE_NOT_SATISFIABLE => {
                // The part may already be the whole file (the app quit between its last byte and
                // the check): it is checked as it is. Otherwise it starts over at the next look.
                let whole = response
                    .headers()
                    .get(reqwest::header::CONTENT_RANGE)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.strip_prefix("bytes */"))
                    .and_then(|total| total.parse::<u64>().ok());
                if whole == Some(offset) && hash.is_none_or(Checksum::valid) {
                    return Ok(offset);
                }
                let _ = dir.remove_file(&part);
                return Err(Halt::Skip(CHANGED));
            }
            _ => {
                // The whole file, whatever was asked for.
                offset = 0;
                hash = fresh()?;
                options.write(true).create(true).truncate(true);
                if loose {
                    let named = [reqwest::header::ETAG, reqwest::header::LAST_MODIFIED]
                        .iter()
                        .find_map(|name| response.headers().get(name))
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned);
                    let mut shared = self.handle.lock();
                    if self.handle.interrupted(self.generation) {
                        return Err(Halt::Stopped);
                    }
                    if let Some(entry) = shared.manifest.items.get_mut(&id) {
                        entry.validator = named;
                    }
                }
                response.content_length()
            }
        };
        let mut file = dir
            .open_with(&part, &options)
            .map_err(|_| Halt::Skip(WRITE))?;
        let mut bytes = offset;
        let mut looked = offset;
        progress(bytes);
        loop {
            if self.handle.interrupted(self.generation) {
                return Err(Halt::Stopped);
            }
            let chunk = match tokio::time::timeout(Duration::from_secs(30), response.chunk()).await
            {
                Ok(Ok(Some(chunk))) => chunk,
                Ok(Ok(None)) => break,
                _ => return Err(Halt::Soon),
            };
            file.write_all(&chunk).map_err(|_| Halt::Skip(WRITE))?;
            if let Some(hash) = hash.as_mut() {
                hash.update(&chunk);
            }
            bytes += chunk.len() as u64;
            progress(bytes);
            // The size the server reported can be missing or wrong: the disk itself is asked as
            // the file grows, and a disk it can't read is taken as full.
            if bytes - looked >= DISK_CHECK {
                looked = bytes;
                if !crate::copy_source::disk_space(dir)
                    .is_ok_and(|(free, total)| room(free, total, 0))
                {
                    return Err(Halt::Full);
                }
            }
        }
        file.sync_all().map_err(|_| Halt::Skip(WRITE))?;
        drop(file);
        if self.handle.interrupted(self.generation) {
            return Err(Halt::Stopped);
        }
        if expected.is_some_and(|expected| bytes < expected) {
            return Err(Halt::Soon);
        }
        if bytes == 0
            || expected.is_some_and(|expected| expected != bytes)
            || !hash.is_none_or(Checksum::valid)
        {
            let _ = dir.remove_file(&part);
            return Err(Halt::Skip(CHANGED));
        }
        Ok(bytes)
    }

    /// Moves a checked part into place. False when a file is already there: the mirror never
    /// writes over a file, its own or anyone's.
    fn finish(&self, id: Uuid, path: &str) -> Result<bool, Halt> {
        let (part, place) = (part_of(id), rel(path));
        match self.dir.hard_link(&part, self.dir, &place) {
            Ok(()) => {
                let _ = self.dir.remove_file(&part);
                Ok(true)
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(false),
            Err(_) if self.dir.symlink_metadata(&place).is_ok() => Ok(false),
            // A disk with no hard links (FAT, some network shares): copied into a file that must
            // be new, so a file that appeared there meanwhile is never replaced.
            Err(_) => {
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                let mut to = match self.dir.open_with(&place, &options) {
                    Ok(file) => file,
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => return Ok(false),
                    Err(_) => return Err(Halt::Skip(WRITE)),
                };
                let copied = self
                    .dir
                    .open(&part)
                    .and_then(|mut from| std::io::copy(&mut from, &mut to))
                    .and_then(|_| to.sync_all());
                drop(to);
                match copied {
                    Ok(()) => {
                        let _ = self.dir.remove_file(&part);
                        Ok(true)
                    }
                    Err(_) => {
                        // The file this made, and only that.
                        let _ = self.dir.remove_file(&place);
                        Err(Halt::Skip(WRITE))
                    }
                }
            }
        }
    }

    /// Gives a copy another name because its own is taken, and records the new name before
    /// anything is placed under it.
    fn rename(&self, id: Uuid, item: &Item) -> Option<String> {
        let mut shared = self.handle.lock();
        // A change came in: the record may already be another folder's.
        if self.handle.interrupted(self.generation) {
            return None;
        }
        let mut taken: HashSet<String> = shared
            .manifest
            .items
            .values()
            .map(|entry| entry.path.to_lowercase())
            .collect();
        let old = shared.manifest.items.get(&id)?.path.clone();
        let folder = old.split('/').next()?;
        let path = place(folder, item, id, &mut taken, &|path| {
            self.dir.symlink_metadata(rel(path)).is_ok()
        });
        shared.manifest.items.get_mut(&id)?.path = path.clone();
        shared.save_manifest().ok()?;
        Some(path)
    }
}

/// Whether the sign-in is unlocked with the PIN just now (used only on older servers that do not
/// issue a non-elevatable offline read grant).
async fn unlocked(library: &Library<'_>) -> Result<bool, Access> {
    library.is_elevated().await
}

/// One look: ask the server what the rules match, bring the record in line, then copy what is
/// missing. Returns how long to wait before the next look.
async fn pass(
    handle: &Handle,
    saved: &SavedConnection,
    backed_up: &[PathBuf],
    changed: &(dyn Fn(bool) + Sync),
) -> Duration {
    let generation = handle.generation.load(Ordering::Acquire);
    let (config, target) = {
        let mut shared = handle.lock();
        if shared.config.paused {
            shared.live.phase = Phase::Idle;
            return REPLAN;
        }
        let target = shared.target();
        if !shared.config.rules.is_empty()
            && validate_copies_folder_against(
                &target,
                backed_up,
                cfg!(any(target_os = "macos", windows)),
            )
            .is_err()
        {
            shared.live.phase = Phase::Idle;
            shared.live.code = Some(BACKED_UP.into());
            return REPLAN;
        }
        // A folder that held copies and is gone is on a drive that isn't connected: nothing is
        // made in its place, and every record is kept for when it is back.
        if !shared.manifest.items.is_empty() && !target.is_dir() {
            shared.live.phase = Phase::Idle;
            shared.live.code = Some(FOLDER.into());
            return RETRY;
        }
        if shared.live.phase == Phase::Idle && !shared.live.planned {
            shared.live.phase = Phase::Checking;
        }
        (shared.config.clone(), target)
    };
    changed(true);
    let set = |phase: Phase| handle.lock().live.phase = phase;
    let fail = |access: Access| match access {
        Access::Offline => {
            set(Phase::Away);
            RETRY
        }
        Access::Elevated => UNLOCKED,
        other => {
            let mut shared = handle.lock();
            shared.live.phase = Phase::Idle;
            shared.live.code = Some(refused(other).into());
            REPLAN
        }
    };

    // With no rules nothing is asked of the server: copies already made become leftovers.
    let library = match config.rules.is_empty() {
        true => None,
        false => match Library::connect(saved).await {
            Ok(library) => Some(library),
            Err(access) => return fail(access),
        },
    };
    let wanted = match &library {
        None => Plan::default(),
        Some(library) => {
            if !library.using_grant() {
                match unlocked(library).await {
                    Ok(false) => {}
                    Ok(true) => return UNLOCKED,
                    Err(access) => return fail(access),
                }
            }
            let wanted = match plan(library, &config).await {
                Ok(plan) => plan,
                Err(access) => return fail(access),
            };
            if library.using_grant() {
                wanted
            } else {
                // Unlocked while it searched on an older server: the answer may hold rule-hidden items.
                match unlocked(library).await {
                    Ok(false) => wanted,
                    Ok(true) => return UNLOCKED,
                    Err(access) => return fail(access),
                }
            }
        }
    };
    let nothing_kept = handle.lock().manifest.items.is_empty();
    if wanted.items.is_empty() && nothing_kept {
        // Nothing to copy and nothing copied: the folder is not made until it is needed.
        let mut shared = handle.lock();
        if handle.interrupted(generation) {
            return Duration::ZERO;
        }
        shared.live.stats = wanted.stats;
        shared.live.planned = true;
        shared.live.phase = Phase::Idle;
        return REPLAN;
    }
    let dir = match std::fs::create_dir_all(&target)
        .and_then(|_| Dir::open_ambient_dir(&target, ambient_authority()))
    {
        Ok(dir) => dir,
        Err(_) => {
            let mut shared = handle.lock();
            shared.live.phase = Phase::Idle;
            shared.live.code = Some(FOLDER.into());
            return REPLAN;
        }
    };
    let exists = |path: &str| dir.symlink_metadata(rel(path)).is_ok();
    let merged = {
        let mut shared = handle.lock();
        if handle.interrupted(generation) {
            return Duration::ZERO;
        }
        let merged = merge(&mut shared.manifest, &wanted, &config, &exists);
        shared.live.stats = wanted.stats.clone();
        shared.live.planned = true;
        // Every copy is in the record before its file is started; a record that can't be saved
        // copies nothing.
        if shared.save_manifest().is_err() {
            shared.live.phase = Phase::Idle;
            shared.live.code = Some(STORE.into());
            return REPLAN;
        }
        shared.live.code = None;
        merged
    };
    for id in &merged.dropped {
        let _ = dir.remove_file(part_of(*id));
    }
    if let Some(library) = &library {
        if !merged.orphans.is_empty() {
            if !library.using_grant() {
                match unlocked(library).await {
                    Ok(false) => {}
                    Ok(true) => return UNLOCKED,
                    Err(access) => return fail(access),
                }
            }
            let prioritized = {
                let shared = handle.lock();
                prioritize_orphans(&merged.orphans, &shared.manifest)
            };
            let mut probed_by_source: BTreeMap<String, Vec<Reason>> = BTreeMap::new();
            let mut classified: Vec<(Uuid, Reason)> = Vec::new();
            for (index, id) in prioritized.iter().enumerate() {
                if handle.interrupted(generation) {
                    return Duration::ZERO;
                }
                let source = handle
                    .lock()
                    .manifest
                    .items
                    .get(id)
                    .map(|entry| entry.source.clone())
                    .unwrap_or_default();
                let reason = if index < MAX_ORPHAN_PROBES {
                    let probed = why_gone(library, *id).await;
                    if let Some(reason) = probed {
                        probed_by_source.entry(source).or_default().push(reason);
                    }
                    probed
                } else {
                    let observed = probed_by_source
                        .get(&source)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    Some(fallback_orphan_reason(observed))
                };
                if let Some(reason) = reason {
                    classified.push((*id, reason));
                }
            }
            if !library.using_grant() {
                match unlocked(library).await {
                    Ok(false) => {}
                    Ok(true) => return UNLOCKED,
                    Err(access) => return fail(access),
                }
            }
            {
                let mut shared = handle.lock();
                if handle.interrupted(generation) {
                    return Duration::ZERO;
                }
                for (id, reason) in classified {
                    if let Some(entry) = shared.manifest.items.get_mut(&id) {
                        entry.leftover = Some(reason);
                    }
                }
                let _ = shared.save_manifest();
            }
        }
    }
    changed(true);
    let Some(library) = library else {
        set(Phase::Idle);
        return REPLAN;
    };

    let mut queue: Vec<(Uuid, String, u64)> = handle
        .lock()
        .manifest
        .items
        .iter()
        .filter(|(_, entry)| !entry.verified && entry.leftover.is_none())
        .map(|(id, entry)| (*id, entry.path.clone(), entry.size))
        .collect();
    queue.sort_by(|a, b| a.1.cmp(&b.1));
    let download = Download {
        library: &library,
        dir: &dir,
        handle,
        generation,
        edited: config.version == Version::Edited,
    };
    let mut saved_at = Instant::now();
    let mut full = false;
    for (id, mut path, size) in queue {
        if handle.interrupted(generation) {
            let _ = handle.lock().save_manifest();
            return Duration::ZERO;
        }
        let Some(item) = wanted.items.get(&id).map(|wanted| &wanted.item) else {
            continue;
        };
        let mut done = None;
        if let Ok(meta) = dir.symlink_metadata(rel(&path)) {
            // A file is already where this copy goes. It is this copy if it checks out (the app
            // quit before recording it, or the record started afresh); otherwise it is somebody's
            // file and the copy goes beside it. A copy only its length can check is taken by its
            // length when the server reports one. ponytail: the edited version's length is not
            // reported, so an edited copy is never taken this way; it is copied again beside it.
            let ours = meta.is_file()
                && match (download.edited, item.external) {
                    (true, _) => false,
                    (false, true) => item.size > 0 && meta.len() == item.size,
                    (false, false) => match Checksum::new(&item.checksum) {
                        Some(checksum) => hash_file(&dir, rel(&path), checksum)
                            .await
                            .is_some_and(Checksum::valid),
                        None => false,
                    },
                };
            if ours {
                let _ = dir.remove_file(part_of(id));
                done = Some(meta.len());
            } else {
                match download.rename(id, item) {
                    Some(renamed) => path = renamed,
                    None => continue,
                }
            }
        }
        if done.is_none() {
            let have = dir
                .symlink_metadata(part_of(id))
                .map(|meta| meta.len())
                .unwrap_or(0);
            // A disk that can't say how full it is is not written to.
            let fits = crate::copy_source::disk_space(&dir)
                .is_ok_and(|(free, total)| room(free, total, size.saturating_sub(have)));
            if !fits {
                full = true;
                break;
            }
            {
                let mut shared = handle.lock();
                shared.live.phase = Phase::Copying;
                shared.live.part = have;
                shared.live.since.get_or_insert((Instant::now(), 0));
            }
            let mut last = have;
            let mut progress = |bytes: u64| {
                let mut shared = handle.lock();
                shared.live.part = bytes;
                if let Some(since) = shared.live.since.as_mut() {
                    since.1 += bytes.saturating_sub(last);
                }
                last = bytes;
                drop(shared);
                changed(false);
            };
            if !library.using_grant() {
                match unlocked(&library).await {
                    Ok(false) => {}
                    Ok(true) => {
                        let mut shared = handle.lock();
                        shared.live.phase = Phase::Idle;
                        shared.live.part = 0;
                        shared.live.since = None;
                        let _ = shared.save_manifest();
                        return UNLOCKED;
                    }
                    Err(access) => return fail(access),
                }
            }
            let mut result = download.fetch(id, &path, item, &mut progress).await;
            if result.is_ok() && !library.using_grant() {
                match unlocked(&library).await {
                    Ok(false) => {}
                    Ok(true) => {
                        let _ = dir.remove_file(part_of(id));
                        let mut shared = handle.lock();
                        shared.live.phase = Phase::Idle;
                        shared.live.part = 0;
                        shared.live.since = None;
                        let _ = shared.save_manifest();
                        return UNLOCKED;
                    }
                    Err(access) => {
                        let _ = dir.remove_file(part_of(id));
                        return fail(access);
                    }
                }
            }
            if result.is_ok() && handle.interrupted(generation) {
                // A pause or a change came in while it was checked: it is not placed.
                result = Err(Halt::Stopped);
            }
            if let Ok(bytes) = result {
                // Placed without ever replacing a file: a name taken meanwhile gets another.
                result = match download.finish(id, &path) {
                    Ok(true) => Ok(bytes),
                    Ok(false) => match download.rename(id, item) {
                        Some(renamed) => {
                            path = renamed;
                            match download.finish(id, &path) {
                                Ok(true) => Ok(bytes),
                                _ => Err(Halt::Skip(WRITE)),
                            }
                        }
                        None if handle.interrupted(generation) => Err(Halt::Stopped),
                        None => Err(Halt::Skip(WRITE)),
                    },
                    Err(halt) => Err(halt),
                };
            }
            match result {
                Ok(bytes) => done = Some(bytes),
                Err(Halt::Full) => {
                    full = true;
                    break;
                }
                Err(halt) => {
                    let mut shared = handle.lock();
                    shared.live.part = 0;
                    let wait = match halt {
                        Halt::Skip(code) => {
                            shared.live.code = Some(code.into());
                            continue;
                        }
                        Halt::Away => {
                            shared.live.phase = Phase::Away;
                            RETRY
                        }
                        Halt::Soon => {
                            shared.live.phase = Phase::Idle;
                            RETRY
                        }
                        Halt::Stopped => {
                            shared.live.phase = Phase::Idle;
                            Duration::ZERO
                        }
                        Halt::Full => Duration::ZERO,
                    };
                    shared.live.since = None;
                    let _ = shared.save_manifest();
                    return wait;
                }
            }
        }
        let mut shared = handle.lock();
        // A change made meanwhile may have swapped the record for another folder's.
        if handle.interrupted(generation) {
            shared.live.phase = Phase::Idle;
            shared.live.part = 0;
            shared.live.since = None;
            return Duration::ZERO;
        }
        shared.live.part = 0;
        if let (Some(bytes), Some(entry)) = (done, shared.manifest.items.get_mut(&id)) {
            entry.path = path;
            entry.size = bytes;
            entry.verified = true;
            entry.validator = None;
            entry.copy = Some(Uuid::new_v4());
        }
        if saved_at.elapsed() >= SAVE_EVERY {
            // A record that stops saving stops the copying: what is on disk is found again later.
            if shared.save_manifest().is_err() {
                shared.live.phase = Phase::Idle;
                shared.live.since = None;
                shared.live.code = Some(STORE.into());
                return REPLAN;
            }
            saved_at = Instant::now();
        }
        drop(shared);
        changed(false);
    }
    let mut shared = handle.lock();
    shared.live.part = 0;
    shared.live.since = None;
    shared.live.phase = match full {
        true => Phase::Full,
        false => Phase::Idle,
    };
    let _ = shared.save_manifest();
    REPLAN
}

// --------------------------------------------------------------------------- the running mirror

struct Session {
    /// The exact sign-in the mirror runs under.
    key: String,
    handle: Handle,
    task: tauri::async_runtime::JoinHandle<()>,
}
impl Session {
    /// Stops at once. A download stops where it is: its part file is carried on from next time.
    fn end(self) {
        self.handle.stop.store(true, Ordering::Release);
        self.task.abort();
    }
}

#[derive(Default)]
pub(crate) struct KeepOffline(Mutex<Option<Session>>);

/// The rules and records of one library on one server, kept apart from every other library's.
/// The sign-in's token is left out, so signing in again finds the same rules and copies.
fn scope(saved: &SavedConnection) -> String {
    let mut scope = Sha256::new();
    for field in [&saved.server_id, &saved.account_id] {
        scope.update((field.len() as u64).to_be_bytes());
        scope.update(field.as_bytes());
    }
    format!("{:x}", scope.finalize())
}

fn publish(app: &AppHandle, handle: &Handle) {
    let _ = app.emit_to("main", "keep-offline", snapshot(app, handle));
}

async fn run(app: AppHandle, handle: Handle, saved: SavedConnection) {
    let sent = Mutex::new(Instant::now());
    // Progress is sent at most twice a second; a change of state at once.
    let changed = |force: bool| {
        let mut sent = sent.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if !force && sent.elapsed() < Duration::from_millis(500) {
            return;
        }
        *sent = Instant::now();
        drop(sent);
        publish(&app, &handle);
    };
    while !handle.stop.load(Ordering::Acquire) {
        if handle.removing.load(Ordering::Acquire) {
            handle.wake.notified().await;
            continue;
        }
        let backed_up = backed_up_folders(&app, &saved);
        let wait = pass(&handle, &saved, &backed_up, &changed).await;
        changed(true);
        tokio::select! {
            _ = handle.wake.notified() => {}
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

/// Starts the mirror for the library signed in to, or returns the one already running for it.
fn start(app: &AppHandle, saved: &SavedConnection) -> Result<Handle, String> {
    let key = crate::connection::photo_session_scope(saved);
    let state = app.state::<KeepOffline>();
    let mut session = state
        .0
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(running) = session.as_ref().filter(|running| running.key == key) {
        return Ok(running.handle.clone());
    }
    if let Some(other) = session.take() {
        other.end();
    }
    let root = crate::import_base(app)?.join(DIR).join(scope(saved));
    std::fs::create_dir_all(&root).map_err(|_| STORE)?;
    let fallback = app
        .path()
        .picture_dir()
        .map_err(|_| FOLDER)?
        .join("Frameleaf Offline");
    let handle = Handle::new(Shared::load(root, fallback)?);
    let task = tauri::async_runtime::spawn(run(app.clone(), handle.clone(), saved.clone()));
    *session = Some(Session {
        key,
        handle: handle.clone(),
        task,
    });
    Ok(handle)
}

/// At sign-in and launch: the mirror carries on for this library.
pub(crate) fn resume(app: &AppHandle, saved: &SavedConnection) {
    let _ = start(app, saved);
}

/// At sign-out, quit or a change of library: the mirror stops. The copies are the person's own
/// files and stay where they are.
pub(crate) fn stop(app: &AppHandle) {
    crate::offline_albums::remote::clear_all_grants();
    let session = app
        .state::<KeepOffline>()
        .0
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(session) = session {
        session.end();
    }
}

// --------------------------------------------------------------------------- commands

async fn session(
    window: &WebviewWindow,
    app: &AppHandle,
    state: &State<'_, DesktopState>,
) -> Result<(Handle, SavedConnection), String> {
    crate::require_local(window)?;
    let current = state.0.lock().await;
    let saved = current.as_ref().ok_or("sign_in_required")?;
    Ok((start(app, saved)?, saved.clone()))
}

#[tauri::command]
pub(crate) async fn keep_offline_status(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Status, String> {
    let (handle, _) = session(&window, &app, &state).await?;
    Ok(snapshot(&app, &handle))
}

fn checked(rules: &[Rule]) -> Result<(), String> {
    let ids: HashSet<&str> = rules.iter().map(|rule| rule.id.as_str()).collect();
    if rules.len() > 200 || ids.len() != rules.len() || !rules.iter().all(Rule::valid) {
        return Err(INVALID.into());
    }
    Ok(())
}

/// The whole list of rules as the page now has it. Taking a rule out deletes nothing: its
/// copies are listed under "No longer in your rules".
#[tauri::command]
pub(crate) async fn keep_offline_set_rules(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    mut rules: Vec<Rule>,
) -> Result<Status, String> {
    let (handle, _) = session(&window, &app, &state).await?;
    checked(&rules)?;
    for album in rules.iter_mut().flat_map(|rule| rule.albums.iter_mut()) {
        album.name = clean(&album.name);
    }
    handle.change(
        |_, config| {
            config.rules = rules;
            Ok(None)
        },
        |live| live.planned = false,
    )?;
    Ok(snapshot(&app, &handle))
}

/// ponytail: copies already made keep the version they were made from when "Copy" changes;
/// only new copies follow it. Record the version per copy if people expect a switch to redo them.
#[tauri::command]
pub(crate) async fn keep_offline_set_options(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    include_videos: bool,
    version: Version,
) -> Result<Status, String> {
    let (handle, _) = session(&window, &app, &state).await?;
    handle.change(
        |_, config| {
            config.include_videos = include_videos;
            config.version = version;
            Ok(None)
        },
        |live| live.planned = false,
    )?;
    Ok(snapshot(&app, &handle))
}

/// "Change…": the copies go to another folder from now on. Copies already made stay where they
/// are, with their own record.
#[tauri::command]
pub(crate) async fn keep_offline_choose_folder(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Status, String> {
    use tauri_plugin_dialog::DialogExt;
    let (handle, saved) = session(&window, &app, &state).await?;
    let current = handle.lock().target();
    let picker = app.clone();
    let chosen = tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = picker
            .dialog()
            .file()
            .set_title("Choose where to keep your offline copies");
        if let Some(start) = nearest(&current) {
            dialog = dialog.set_directory(start);
        }
        dialog
            .blocking_pick_folder()
            .and_then(|folder| folder.into_path().ok())
    })
    .await
    .map_err(|_| FOLDER)?;
    if let Some(folder) = chosen {
        if !folder.is_absolute() || !folder.is_dir() {
            return Err(FOLDER.into());
        }
        let backed_up = backed_up_folders(&app, &saved);
        validate_copies_folder_against(
            &folder,
            &backed_up,
            cfg!(any(target_os = "macos", windows)),
        )?;
        let chosen = folder.to_string_lossy().into_owned();
        // The new folder's record is read before anything changes: if it can't be, the copies
        // keep going where they were.
        handle.change(
            |shared, config| {
                shared.save_manifest()?;
                let manifest = read_record(&manifest_path(&shared.root, Path::new(&chosen)))?;
                config.target = Some(chosen);
                Ok(Some(manifest))
            },
            |live| *live = Live::default(),
        )?;
    }
    Ok(snapshot(&app, &handle))
}

#[tauri::command]
pub(crate) async fn keep_offline_control(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    action: String,
) -> Result<Status, String> {
    let (handle, _) = session(&window, &app, &state).await?;
    let paused = match action.as_str() {
        "pause" => true,
        "resume" => false,
        _ => return Err(INVALID.into()),
    };
    handle.change(
        |_, config| {
            config.paused = paused;
            Ok(None)
        },
        |live| {
            live.phase = Phase::Idle;
            live.since = None;
        },
    )?;
    Ok(snapshot(&app, &handle))
}

/// The albums the Add Rule sheet lists.
#[tauri::command]
pub(crate) async fn keep_offline_albums(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<Vec<AlbumChoice>, String> {
    let (_, saved) = session(&window, &app, &state).await?;
    let library = Library::connect(&saved).await.map_err(refused)?;
    if !library.using_grant() && unlocked(&library).await.map_err(refused)? {
        return Err(DENIED.into());
    }
    let (choices, _) = album_list(&library).await.map_err(refused)?;
    if !library.using_grant() && unlocked(&library).await.map_err(refused)? {
        return Err(DENIED.into());
    }
    Ok(choices)
}

#[derive(Serialize)]
pub(crate) struct Preview {
    items: u64,
    bytes: u64,
}

/// What these rules would add to what is already kept, for the Add Rule sheet.
#[tauri::command]
pub(crate) async fn keep_offline_preview(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    rules: Vec<Rule>,
) -> Result<Preview, String> {
    let (handle, saved) = session(&window, &app, &state).await?;
    checked(&rules)?;
    let config = Config {
        rules,
        ..handle.lock().config.clone()
    };
    let library = Library::connect(&saved).await.map_err(refused)?;
    if !library.using_grant() && unlocked(&library).await.map_err(refused)? {
        return Err(DENIED.into());
    }
    let wanted = plan(&library, &config).await.map_err(refused)?;
    if !library.using_grant() && unlocked(&library).await.map_err(refused)? {
        return Err(DENIED.into());
    }
    let shared = handle.lock();
    let mut preview = Preview { items: 0, bytes: 0 };
    for (id, wanted) in &wanted.items {
        let kept = shared
            .manifest
            .items
            .get(id)
            .is_some_and(|entry| entry.leftover.is_none());
        if !kept {
            preview.items += 1;
            preview.bytes += wanted.item.size;
        }
    }
    Ok(preview)
}

/// "Remove These Files…", once the person has confirmed the list named by `key`. Pauses the
/// mirror and blocks concurrent rule/folder edits while leftovers are moved to the Bin so a
/// re-matched copy cannot be trashed or another folder's manifest mutated.
#[tauri::command]
pub(crate) async fn keep_offline_remove_leftovers(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    key: String,
) -> Result<Status, String> {
    struct RemovingGuard<'a>(&'a Handle);
    impl Drop for RemovingGuard<'_> {
        fn drop(&mut self) {
            self.0.removing.store(false, Ordering::Release);
            self.0.wake.notify_one();
        }
    }

    let (handle, _) = session(&window, &app, &state).await?;
    let _remove_lock = handle.remove_lock.lock().await;
    handle.removing.store(true, Ordering::Release);
    let _guard = RemovingGuard(&handle);
    let generation = handle.generation.fetch_add(1, Ordering::AcqRel) + 1;
    let (dir, target, list) = {
        let mut shared = handle.lock();
        let target = shared.target();
        if leftover_key(&shared.manifest, &target) != key {
            return Err(LISTED.into());
        }
        let dir = Dir::open_ambient_dir(&target, ambient_authority()).map_err(|_| FOLDER)?;
        shared.live.phase = Phase::Idle;
        shared.live.part = 0;
        shared.live.since = None;
        (dir, target, leftover_list(&shared.manifest))
    };
    let target_for_work = target.clone();
    let (gone, failed) = tauri::async_runtime::spawn_blocking(move || {
        remove_leftovers(&dir, &target_for_work, &list, &move_to_bin)
    })
    .await
    .map_err(|_| REMOVE)?;
    {
        let mut shared = handle.lock();
        if shared.target() == target && handle.generation.load(Ordering::Acquire) == generation {
            for (id, path) in gone {
                let same = shared
                    .manifest
                    .items
                    .get(&id)
                    .is_some_and(|entry| entry.path == path && entry.leftover.is_some());
                if same {
                    shared.manifest.items.remove(&id);
                }
            }
            shared.save_manifest()?;
        }
    }
    drop(_guard);
    publish(&app, &handle);
    if failed > 0 {
        return Err(REMOVE.into());
    }
    Ok(snapshot(&app, &handle))
}

/// Opens the folder of copies, or one of its folders, in the file manager.
#[tauri::command]
pub(crate) async fn keep_offline_show(
    window: WebviewWindow,
    app: AppHandle,
    state: State<'_, DesktopState>,
    folder: Option<String>,
) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    let (handle, _) = session(&window, &app, &state).await?;
    let mut place = handle.lock().target();
    if let Some(folder) = folder {
        // Only a folder the record itself names.
        let known = handle
            .lock()
            .manifest
            .items
            .values()
            .any(|entry| entry.path.split('/').next() == Some(folder.as_str()));
        if !known {
            return Err(FOLDER.into());
        }
        place.push(folder);
    }
    let place = nearest(&place).ok_or(FOLDER)?;
    app.opener()
        .open_path(place.to_string_lossy(), None::<&str>)
        .map_err(|_| FOLDER.into())
}

#[cfg(test)]
#[path = "keep_offline_tests.rs"]
mod tests;
