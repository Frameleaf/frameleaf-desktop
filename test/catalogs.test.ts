import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  broughtLine, canRetry, lastRead, lockedMessage, missingLine, missingNote, missingTitle, pagePill, pageState, readingProgress, recordState,
  rootRow, skippedRows, tiles, type CatalogRecord, type CatalogSummary,
} from '../src/catalogs.ts';
import type { WatchedFolder } from '../src/folder-watch.ts';

const summary = (overrides: Partial<CatalogSummary> = {}): CatalogSummary => ({
  app: 'lightroom', name: 'Taylor Photos.lrcat', path: '/Users/taylor/Pictures/Lightroom/Taylor Photos.lrcat', snapshot: false,
  counts: { found: 48_212, missing: 318, keywords: 1_946, collections: 84, smart: 23, variants: 212 },
  roots: [
    { path: '/Users/taylor/Pictures/Lightroom masters', name: 'Lightroom masters', photos: 31_902, present: true, drive: null },
    { path: '/Volumes/Studio RAID/Shoots', name: 'Shoots', photos: 16_009, present: true, drive: 'Studio RAID' },
    { path: '/Volumes/Archive SSD/2019', name: '2019', photos: 0, present: false, drive: 'Archive SSD' },
  ],
  missing: [
    { where: '/Volumes/Archive SSD/2019/Iceland', count: 188, reason: 'drive', drive: 'Archive SSD' },
    { where: '/Users/taylor/Pictures/Lightroom masters/2024/Scotland', count: 17, reason: 'moved', drive: null },
  ],
  ...overrides,
});
const record = (overrides: Partial<CatalogRecord> = {}): CatalogRecord => ({
  ...summary(), id: 'c1', sources: { '/Users/taylor/Pictures/Lightroom masters': 'a', '/Volumes/Studio RAID/Shoots': 'b' },
  problems: {}, error: null, lastRead: Date.UTC(2026, 11, 5, 10, 42), verifiedAtRead: 47_911, brought: 47_894, ...overrides,
});
const folder = (id: string, overrides: Partial<WatchedFolder> = {}): WatchedFolder => ({
  slot: `slot-${id}`, id, name: id, path: `/${id}`, album: null, status: 'watching', reason: null, drive: null, files: null, view: null, ...overrides,
});
const settled = [folder('a', { files: 31_902 }), folder('b', { files: 16_009 })];

test('the review counts what the catalog holds, with the mock’s labels', () => {
  assert.deepEqual(tiles(summary()), [
    { label: 'Photos found', value: '48,212', note: 'In 3 folders' },
    { label: 'Missing or offline', value: '318', note: 'Skipped for now' },
    { label: 'Keywords', value: '1,946', note: 'With their hierarchy' },
    { label: 'Collections', value: '84', note: 'Become albums' },
  ]);
  assert.deepEqual(skippedRows(summary()).map(row => row.sub), [
    '23 are skipped. They are saved searches, not lists of photos, so there is nothing to bring over.',
    'Your edits stay in Lightroom Classic. Your library gets each photo as the camera made it.',
    'The original is imported once; 212 virtual copies are noted.',
  ]);
  // None to skip: the line says what would happen, without a count of nothing.
  const none = summary({ counts: { found: 1, missing: 0, keywords: 0, collections: 0, smart: 0, variants: 1 } });
  assert.deepEqual(skippedRows(none).map(row => row.sub), [
    'They are saved searches, not lists of photos, so there is nothing to bring over.',
    'Your edits stay in Lightroom Classic. Your library gets each photo as the camera made it.',
    'The original is imported once; 1 virtual copy is noted.',
  ]);
});

test('missing and offline files say where and why, and never stop the read', () => {
  const catalog = summary();
  assert.equal(missingTitle(318), '318 files are missing or offline');
  assert.equal(missingTitle(1), '1 file is missing or offline');
  assert.match(missingNote(catalog.missing), /once the drive is connected/);
  assert.match(missingNote([catalog.missing[1]!]), /once they’re back where the catalog expects them/);
  assert.equal(missingLine(catalog.missing[0]!, 'lightroom'), '188 files · the drive “Archive SSD” isn’t connected');
  assert.equal(missingLine(catalog.missing[1]!, 'lightroom'), '17 files · moved or renamed outside Lightroom Classic');
  assert.equal(
    lockedMessage(catalog),
    '“Taylor Photos.lrcat” is open in Lightroom Classic, so Frameleaf read a snapshot of it instead. Nothing was written next to your catalog, and Lightroom Classic carries on as usual. Changes you make there come across on the next read.',
  );
});

test('the page shows the review, the read in progress, or what was read', () => {
  assert.equal(pageState(null, [], []), 'empty');
  assert.equal(pagePill('empty'), null);
  assert.equal(pageState(summary(), [record()], settled), 'review');
  assert.equal(pageState(summary({ snapshot: true }), [], []), 'locked');
  assert.deepEqual(pagePill('locked'), ['off', 'Read from a snapshot']);
  assert.equal(pageState(null, [record()], settled), 'done');
  assert.deepEqual(pagePill('done'), ['ok', 'Up to date']);
  // A folder still uploading, or paused by the person, keeps the catalog reading.
  assert.equal(pageState(null, [record()], [folder('a', { status: 'uploading', files: 12_000 }), settled[1]!]), 'reading');
  assert.equal(recordState(record(), [folder('a', { status: 'paused', files: 31_902 }), settled[1]!]), 'reading');
  // Never read yet, or just started with nothing in the library: reading.
  assert.equal(recordState(record({ lastRead: null }), settled), 'reading');
  assert.equal(recordState(record({ verifiedAtRead: 0, brought: 0 }), [folder('a'), folder('b')]), 'reading');
});

test('a read that stopped, and a folder that is not backed up, say so instead of Up to date', () => {
  // The backend reads the catalog in once its folders verify more photos; the page shows the result.
  const more = [folder('a', { files: 31_950 }), settled[1]!];
  assert.equal(recordState(record(), more), 'reading');
  assert.deepEqual(pagePill('reading', true), ['bad', 'Needs you']);
  assert.deepEqual(pagePill('done', true), ['bad', 'Needs you']);
  assert.deepEqual(pagePill('review', true), ['off', 'Ready to read']);
  const r = record({ problems: { '/Volumes/Studio RAID/Shoots': 'folder_watch_limit', '/Users/taylor/Pictures/Lightroom masters': 'catalog_folder_not_backed_up' } });
  const shoots = rootRow(r.roots[1]!, 'reading', r, settled);
  assert.deepEqual([shoots.pill, shoots.problem], [['bad', 'Needs you'], 'folder_watch_limit']);
  assert.deepEqual(rootRow(r.roots[0]!, 'reading', r, settled).pill, ['off', 'Not backed up']);
  // A folder skipped because all eight were in use keeps Read Again on the reading view; one the
  // person left out, or nothing wrong, does not.
  assert.equal(canRetry(r), true);
  assert.equal(canRetry(record({ problems: { '/Volumes/Studio RAID/Shoots': 'catalog_folder_not_backed_up' } })), false);
  assert.equal(canRetry(record()), false);
  assert.equal(canRetry(record({ error: 'catalog_server_unavailable' })), true);
  // A folder backed up before catalogs says so, with nothing to do and nothing to try again.
  const earlier = record({ problems: { '/Volumes/Studio RAID/Shoots': 'catalog_folder_backed_up_earlier' } });
  const row = rootRow(earlier.roots[1]!, 'done', earlier, settled);
  assert.deepEqual([row.pill, row.problem], [['ok', 'Will be backed up'], 'catalog_folder_backed_up_earlier']);
  assert.equal(canRetry(earlier), false);
  // A drive that isn't connected says that first.
  assert.deepEqual(rootRow(r.roots[2]!, 'reading', r, settled).pill, ['off', 'Drive not connected']);
});

test('reading shows how far the backup has got, folder by folder', () => {
  const uploading = [folder('a', { status: 'uploading', files: 12_400 })];
  assert.deepEqual(readingProgress(record(), uploading), { line: 'Backing up 12,400 of 48,212', percent: 26 });
  const r = record();
  assert.deepEqual(rootRow(r.roots[0]!, 'reading', r, uploading).pill, ['wait', 'Backing up']);
  assert.deepEqual(rootRow(r.roots[1]!, 'reading', r, uploading).pill, ['off', 'Next']);
  assert.deepEqual(rootRow(r.roots[1]!, 'reading', r, settled).pill, ['ok', 'Up to date']);
  const offline = rootRow(r.roots[2]!, 'review', null, []);
  assert.deepEqual(offline.pill, ['off', 'Drive not connected']);
  assert.equal(offline.sub, '/Volumes/Archive SSD/2019 · 0 photos · backed up when the drive is connected');
  assert.equal(offline.icon, 'drive');
  const review = rootRow(r.roots[0]!, 'review', null, []);
  assert.deepEqual(review, { icon: 'folder', sub: '/Users/taylor/Pictures/Lightroom masters · 31,902 photos', pill: ['ok', 'Will be backed up'], problem: null });
});

test('a read catalog says when and what came across', () => {
  assert.equal(broughtLine(record()), '47,894 photos, 1,946 keywords and 84 collections brought in');
  assert.equal(
    broughtLine(record({ brought: 1, counts: { found: 1, missing: 0, keywords: 1, collections: 1, smart: 0, variants: 0 } })),
    '1 photo, 1 keyword and 1 collection brought in',
  );
  const local = new Date(2026, 11, 5, 10, 42).getTime();
  assert.equal(lastRead(local), '5 December at 10:42');
});

test('FL-1039: Capture One and Photos read with their own words', () => {
  const studio = summary({
    app: 'captureone', name: 'Studio 2026', path: '/Users/taylor/Pictures/Capture One/Studio 2026.cocatalog',
    counts: { found: 21_640, missing: 46, keywords: 612, collections: 37, smart: 9, variants: 64 },
  });
  assert.deepEqual(tiles(studio).map(tile => [tile.label, tile.note]), [
    ['Photos found', 'In 3 folders'], ['Missing or offline', 'Skipped for now'], ['Keywords', 'With their hierarchy'], ['Albums', 'Stay albums'],
  ]);
  assert.deepEqual(skippedRows(studio).map(row => row.sub), [
    '9 are skipped. They are saved searches, not lists of photos, so there is nothing to bring over.',
    'Your edits stay in Capture One. Your library gets each photo as the camera made it.',
    'The original is imported once; 64 extra variants are noted.',
  ]);
  assert.match(lockedMessage({ ...studio, snapshot: true }), /^“Studio 2026” is open in Capture One/);

  const library = summary({
    app: 'photos', name: 'Photos Library', path: '/Users/taylor/Pictures/Photos Library.photoslibrary',
    counts: { found: 26_480, missing: 642, keywords: 138, collections: 96, smart: 7, variants: 0 },
    roots: [{ path: '/Users/taylor/Pictures/Photos Library.photoslibrary/originals', name: 'Photos Library', photos: 25_838, present: true, drive: null }],
    missing: [{ where: 'iCloud Photos', count: 642, reason: 'icloud', drive: null }],
  });
  assert.deepEqual(tiles(library), [
    { label: 'Photos and videos found', value: '26,480', note: 'In your Photos library' },
    { label: 'Not on this Mac', value: '642', note: 'Skipped for now' },
    { label: 'Keywords', value: '138', note: 'On the same photos' },
    { label: 'Albums', value: '96', note: 'Stay albums' },
  ]);
  assert.equal(missingTitle(642, 'photos'), '642 originals aren’t on this Mac');
  assert.match(missingNote(library.missing), /Download Originals to this Mac/);
  assert.equal(missingLine(library.missing[0]!, 'photos'), '642 originals · the original is kept in iCloud, not on this Mac');
  assert.equal(
    missingLine({ where: 'Outside the Photos library', count: 3, reason: 'referenced', drive: null }, 'photos'),
    '3 originals · the original is kept outside the Photos library',
  );
  // Live Photo motion, RAW pairs and shared albums are said to stay in Photos.
  assert.deepEqual(skippedRows(library).map(row => row.title).slice(2), ['Live Photo motion and RAW pairs', 'Shared albums']);
  assert.equal(
    broughtLine({ ...record(), ...library, brought: 25_838 }),
    '25,838 photos and videos, 138 keywords and 96 albums brought in',
  );

  // Before macOS lets Frameleaf in, nothing is counted.
  const waiting = { ...library, permission: true };
  assert.equal(pageState(waiting, [], []), 'permission');
  assert.deepEqual(pagePill('permission'), ['off', 'Needs permission']);
  assert.equal(skippedRows(waiting)[0]!.sub, 'They are saved searches, not lists of photos, so there is nothing to bring over.');
  assert.equal(rootRow(waiting.roots[0]!, 'permission', null, []).sub, '/Users/taylor/Pictures/Photos Library.photoslibrary/originals');
});
