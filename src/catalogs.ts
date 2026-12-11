// FL-1038: the Catalogs page. What each state shows, from what the backend read
// (src-tauri/src/catalogs.rs). Copy follows the approved FL-800 mock (the FL-1038 / FL-1039 states).
import type { FolderStatus, WatchedFolder } from './folder-watch.ts';

export type CatalogApp = 'lightroom';
export type Counts = { found: number; missing: number; keywords: number; collections: number; smart: number; variants: number };
export type CatalogRoot = { path: string; name: string; photos: number; present: boolean; drive: string | null };
export type MissingGroup = { where: string; count: number; reason: 'drive' | 'moved'; drive: string | null };
/** A catalog chosen for review: what Frameleaf found in it. */
export type CatalogSummary = {
  app: CatalogApp; name: string; path: string; snapshot: boolean; counts: Counts; roots: CatalogRoot[]; missing: MissingGroup[];
};
/**
 * A catalog being read in, or read: its last read, the watched folder of each of its folders, why a
 * folder isn't backed up (an error code, by folder) and why the last read stopped.
 */
export type CatalogRecord = CatalogSummary & {
  id: string; sources: Record<string, string>; problems: Record<string, string>; error: string | null;
  lastRead: number | null; verifiedAtRead: number; brought: number;
};
export type Tone = 'ok' | 'wait' | 'off' | 'bad';
export type PageState = 'empty' | 'review' | 'locked' | 'reading' | 'done';
type Line = { title: string; sub: string };

export const READ_FOOT = 'Frameleaf reads your catalog where it is. Your photos aren’t moved or changed, and the catalog keeps working in its own app.';
const DRIVE_NOTE = 'They’re skipped, and everything else comes across as usual. They’re picked up on the next read once the drive is connected.';
const MOVED_NOTE = 'They’re skipped, and everything else comes across as usual. They’re picked up on the next read once they’re back where the catalog expects them.';

const n = (value: number) => value.toLocaleString('en-US');
const plural = (value: number, one: string, many: string) => `${n(value)} ${value === 1 ? one : many}`;

/** The catalogs Frameleaf reads, in the mock's order. `ready` until FL-1039 turns the others on. */
export const CATALOGS = [
  { id: 'lightroom', name: 'Lightroom Classic', detail: 'Ratings, flags, keywords and collections from a .lrcat catalog', ready: true, mac: false },
  { id: 'captureone', name: 'Capture One', detail: 'Ratings, colour tags, keywords and albums from a catalog or session', ready: false, mac: false },
  { id: 'photos', name: 'Apple Photos', detail: 'Albums, favourites and keywords from your Photos library', ready: false, mac: true },
] as const;

const APPS: Record<CatalogApp, {
  appName: string; noun: string; kind: string; collections: [string, string]; then: string; brings: Line[];
  skipped: (counts: Counts) => (Line & { known?: string })[];
}> = {
  lightroom: {
    appName: 'Lightroom Classic',
    noun: 'Catalog',
    kind: 'Lightroom Classic catalog',
    collections: ['Collections', 'Become albums'],
    then: 'Adding ratings, keywords and collections',
    brings: [
      { title: 'Star ratings', sub: '1 to 5 stars, on the same photos in your library.' },
      { title: 'Pick and reject flags', sub: 'Picks and rejects keep their flag. A rejected photo is still backed up; nothing is removed.' },
      { title: 'Colour labels', sub: 'Red, yellow, green, blue and purple, with the names you gave them.' },
      { title: 'Keywords with their hierarchy', sub: 'A keyword inside another, like Places > Italy > Rome, stays inside it.' },
      { title: 'Collections as albums', sub: 'Each collection becomes an album with the same photos in it.' },
      { title: 'Captions and titles', sub: 'Shown with each photo as its description and title.' },
    ],
    skipped: counts => [
      {
        title: 'Smart collections', sub: 'They are saved searches, not lists of photos, so there is nothing to bring over.',
        known: counts.smart ? `${counts.smart === 1 ? '1 is' : `${n(counts.smart)} are`} skipped. They are saved searches, not lists of photos, so there is nothing to bring over.` : undefined,
      },
      { title: 'Develop settings', sub: 'Your edits stay in Lightroom Classic. Your library gets each photo as the camera made it.' },
      {
        title: 'Virtual copies', sub: 'The original is imported once; virtual copies are noted.',
        known: counts.variants ? `The original is imported once; ${counts.variants === 1 ? '1 virtual copy is' : `${n(counts.variants)} virtual copies are`} noted.` : undefined,
      },
    ],
  },
};

export function appCopy(app: CatalogApp) {
  const copy = APPS[app];
  return { appName: copy.appName, noun: copy.noun, kind: copy.kind, brings: copy.brings, then: copy.then };
}

/** The review's four counts under the catalog's row. */
export function tiles(catalog: CatalogSummary): { label: string; value: string; note: string }[] {
  const [collections, collectionsNote] = APPS[catalog.app].collections;
  return [
    { label: 'Photos found', value: n(catalog.counts.found), note: `In ${plural(catalog.roots.length, 'folder', 'folders')}` },
    { label: 'Missing or offline', value: n(catalog.counts.missing), note: 'Skipped for now' },
    { label: 'Keywords', value: n(catalog.counts.keywords), note: 'With their hierarchy' },
    { label: collections, value: n(catalog.counts.collections), note: collectionsNote },
  ];
}

/** Not brought over: each line, with its count once the catalog has been counted. */
export function skippedRows(catalog: CatalogSummary): Line[] {
  return APPS[catalog.app].skipped(catalog.counts).map(row => ({ title: row.title, sub: row.known ?? row.sub }));
}

export function missingTitle(count: number): string {
  return count === 1 ? '1 file is missing or offline' : `${n(count)} files are missing or offline`;
}
export function missingNote(groups: MissingGroup[]): string {
  return groups.some(group => group.reason === 'drive') ? DRIVE_NOTE : MOVED_NOTE;
}
export function missingReason(group: MissingGroup, app: CatalogApp): string {
  if (group.reason === 'moved') return `moved or renamed outside ${APPS[app].appName}`;
  return group.drive ? `the drive “${group.drive}” isn’t connected` : 'its drive isn’t connected';
}
export function missingLine(group: MissingGroup, app: CatalogApp): string {
  return `${plural(group.count, 'file', 'files')} · ${missingReason(group, app)}`;
}

export function lockedMessage(catalog: CatalogSummary): string {
  const { appName, noun } = APPS[catalog.app];
  return `“${catalog.name}” is open in ${appName}, so Frameleaf read a snapshot of it instead. Nothing was written next to your ${noun.toLowerCase()}, and ${appName} carries on as usual. Changes you make there come across on the next read.`;
}

/** The watched folders backing up a catalog's folders. */
function foldersOf(record: CatalogRecord, folders: WatchedFolder[]): WatchedFolder[] {
  const ids = new Set(Object.values(record.sources));
  return folders.filter(folder => ids.has(folder.id));
}
/** Files the server has verified across the catalog's folders now. */
export function verifiedNow(record: CatalogRecord, folders: WatchedFolder[]): number {
  return foldersOf(record, folders).reduce((sum, folder) => sum + (folder.files ?? 0), 0);
}
// Still backing up: uploading, waiting for the server or the network, or paused by the person.
const busyStatuses: readonly FolderStatus[] = ['uploading', 'waiting', 'paused'];

/** Reading while its folders are backing up and until what they backed up has been read in. */
export function recordState(record: CatalogRecord, folders: WatchedFolder[]): 'reading' | 'done' {
  if (record.lastRead === null) return 'reading';
  if (foldersOf(record, folders).some(folder => busyStatuses.includes(folder.status))) return 'reading';
  if (verifiedNow(record, folders) > record.verifiedAtRead) return 'reading';
  // Nothing of it is in the library yet: its folders have only just started.
  const here = record.counts.found - record.counts.missing;
  return here > 0 && record.brought === 0 && record.verifiedAtRead === 0 ? 'reading' : 'done';
}

export function pageState(review: CatalogSummary | null, records: CatalogRecord[], folders: WatchedFolder[]): PageState {
  if (review) return review.snapshot ? 'locked' : 'review';
  if (records.some(record => recordState(record, folders) === 'reading')) return 'reading';
  return records.length ? 'done' : 'empty';
}

const pills: Record<Exclude<PageState, 'empty'>, [Tone, string]> = {
  review: ['off', 'Ready to read'],
  locked: ['off', 'Read from a snapshot'],
  reading: ['wait', 'Reading'],
  done: ['ok', 'Up to date'],
};
/** Said under a folder, but nothing to do or try again: left out, or backed up before catalogs. */
const NOTES = new Set(['catalog_folder_not_backed_up', 'catalog_folder_backed_up_earlier']);

/**
 * Read Again belongs on the reading view: the last read stopped, or a folder couldn't be added (all
 * eight in use, say) and can be tried again once that's sorted.
 */
export function canRetry(record: CatalogRecord): boolean {
  return record.error !== null || Object.values(record.problems).some(code => !NOTES.has(code));
}

/** `needsYou`: a read stopped, and the page says why. */
export function pagePill(state: PageState, needsYou = false): [Tone, string] | null {
  if (needsYou && (state === 'reading' || state === 'done')) return ['bad', 'Needs you'];
  return state === 'empty' ? null : pills[state];
}

/** "Backing up 12,400 of 48,212" with its bar. */
export function readingProgress(record: CatalogRecord, folders: WatchedFolder[]): { line: string; percent: number } {
  const total = record.counts.found;
  const done = Math.min(verifiedNow(record, folders), total);
  return { line: `Backing up ${n(done)} of ${n(total)}`, percent: total > 0 ? Math.round((done / total) * 100) : 0 };
}

/** One row per folder the catalog keeps its photos in. */
export function rootRow(root: CatalogRoot, state: PageState, record: CatalogRecord | null, folders: WatchedFolder[]): {
  icon: 'drive' | 'folder'; sub: string; pill: [Tone, string]; problem: string | null;
} {
  const offline = !root.present;
  const folder = record ? folders.find(item => item.id === record.sources[root.path]) : undefined;
  const problem = record?.problems[root.path] ?? null;
  let pill: [Tone, string];
  if (offline) pill = ['off', 'Drive not connected'];
  else if (problem === 'catalog_folder_not_backed_up') pill = ['off', 'Not backed up'];
  else if (problem && !NOTES.has(problem)) pill = ['bad', 'Needs you'];
  else if (state !== 'reading') pill = ['ok', 'Will be backed up'];
  else if (folder?.status === 'uploading') pill = ['wait', 'Backing up'];
  else if (folder?.status === 'watching' && (folder.files ?? 0) >= root.photos) pill = ['ok', 'Up to date'];
  else pill = ['off', 'Next'];
  return {
    icon: root.drive ? 'drive' : 'folder',
    sub: `${root.path} · ${plural(root.photos, 'photo', 'photos')}${offline ? ' · backed up when the drive is connected' : ''}`,
    pill,
    problem,
  };
}
export function foldersTitle(roots: CatalogRoot[]): string {
  return roots.length === 1 ? 'What will be backed up' : 'Folders that will be backed up';
}

const months = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
/** "5 December at 10:42" */
export function lastRead(ms: number): string {
  const date = new Date(ms);
  const time = `${String(date.getHours()).padStart(2, '0')}:${String(date.getMinutes()).padStart(2, '0')}`;
  return `${date.getDate()} ${months[date.getMonth()]} at ${time}`;
}
/** "47,894 photos, 1,946 keywords and 84 collections brought in" */
export function broughtLine(record: CatalogRecord): string {
  const collections = APPS[record.app].collections[0].toLowerCase();
  return `${plural(record.brought, 'photo', 'photos')}, ${plural(record.counts.keywords, 'keyword', 'keywords')} and ${n(record.counts.collections)} ${record.counts.collections === 1 ? collections.replace(/s$/, '') : collections} brought in`;
}
export function doneTitle(records: CatalogRecord[]): string {
  return records.length === 1 ? 'Read into your library' : 'Catalogs you’ve read';
}
