import assert from 'node:assert/strict';
import { test } from 'node:test';
import { about, addsLine, albumKept, estimate, filling, leftoverRow, pagePill, ruleLine, withAlbums, type OfflineStatus, type Rule } from '../src/keep-offline.ts';

const GB = 1e9;
const status = (overrides: Partial<OfflineStatus> = {}): OfflineStatus => ({
  state: 'ready', rules: [], includeVideos: true, version: 'original', target: '~/Pictures/Frameleaf Offline', disk: 'Macintosh HD',
  items: 5_904, bytes: 61.3 * GB, videoBytes: 9.8 * GB, copiedItems: 5_904, copiedBytes: 61.3 * GB,
  free: 212 * GB, total: 500 * GB, secondsLeft: null, leftovers: [], leftoverKey: '', code: null, ...overrides,
});
const album = (id: string, name: string): Rule => ({ id: `rule-${id}`, albums: [{ id, name }], minRating: null, takenAfter: null, takenBefore: null });

test('the page pill says one of the mock’s states', () => {
  assert.deepEqual(pagePill(status()), ['ok', 'Up to date']);
  assert.deepEqual(pagePill(status({ state: 'filling', copiedItems: 1_204 })), ['wait', 'Copying 1,204 of 5,904']);
  assert.deepEqual(pagePill(status({ state: 'nospace' })), ['bad', 'Not enough space']);
  assert.deepEqual(pagePill(status({ state: 'away' })), ['off', 'Away from home']);
  assert.deepEqual(pagePill(status({ state: 'off' })), ['off', 'Off']);
  assert.deepEqual(pagePill(status({ state: 'paused' })), ['off', 'Paused']);
});

test('a rule row says how many photos and videos it keeps, once the server has answered', () => {
  assert.equal(ruleLine({ items: 1_284, bytes: 14.6 * GB }), '1,284 photos and videos · 14.6 GB');
  assert.equal(ruleLine({ items: 1, bytes: 2e6 }), '1 photo or video · 2 MB');
  assert.equal(ruleLine({ items: null, bytes: null }), 'Counting…');
});

test('the estimate counts what is still to copy and stops short of 95% full', () => {
  // Nothing copied yet: 61.3 GB needed, 212 GB free on a 500 GB disk.
  const fresh = estimate(status({ copiedBytes: 0 }));
  assert.equal(fresh.needs, 61.3 * GB);
  assert.equal(fresh.fits, true);
  assert.equal(Math.round(fresh.left! / GB * 10) / 10, 150.7);
  // Already copied bytes are already off the free space.
  assert.equal(estimate(status()).left, 212 * GB);
  // 38 GB free on a 500 GB disk: only 13 GB may be used before 95%.
  const full = estimate(status({ copiedBytes: 0, free: 38 * GB }));
  assert.equal(full.fits, false);
  assert.equal(Math.round(full.short / GB * 10) / 10, 48.3);
  // A disk that won't say: no tiles invented.
  assert.deepEqual(estimate(status({ free: null, total: null })), { needs: 61.3 * GB, free: null, left: null, fits: true, short: 0 });
});

test('the Add Rule sheet says what the rule adds and whether it fits', () => {
  assert.equal(addsLine({ items: 2_006, bytes: 38.4 * GB }, status()), 'Adds 2,006 photos and videos · 38.4 GB · 174 GB left on this disk afterwards');
  assert.equal(addsLine({ items: 2_006, bytes: 38.4 * GB }, status({ free: 20 * GB })), 'Adds 2,006 photos and videos · 38.4 GB · doesn’t fit on this disk');
  assert.equal(addsLine({ items: 1, bytes: 3e6 }, status({ free: null })), 'Adds 1 photo or video · 3 MB');
});

test('copying shows progress and a time left, and says it carries on after a quit', () => {
  const copying = filling(status({ state: 'filling', copiedItems: 1_204, copiedBytes: 12.4 * GB, secondsLeft: 2_400 }));
  assert.equal(copying.title, 'Copying 1,204 of 5,904 photos and videos');
  assert.equal(copying.line, '12.4 GB of 61.3 GB · about 40 minutes left on this network. Quit any time; it carries on.');
  assert.equal(copying.percent, 20);
  assert.equal(filling(status({ state: 'filling', copiedBytes: 0 })).line, '0 bytes of 61.3 GB. Quit any time; it carries on.');
  assert.equal(filling(status({ state: 'paused', copiedItems: 3, copiedBytes: 0 })).title, 'Paused at 3 of 5,904 photos and videos');
  assert.equal(about(30), 'less than a minute');
  assert.equal(about(60), 'about 1 minute');
  assert.equal(about(7_200), 'about 2 hours');
});

test('each leftover says what it is and why it is still here', () => {
  assert.deepEqual(leftoverRow({ reason: 'rule', source: 'Garden', album: true, folder: 'Garden', items: 233, bytes: 1.2 * GB }),
    { title: 'Album “Garden”', reason: 'You took this album out of your rules' });
  assert.deepEqual(leftoverRow({ reason: 'left', source: 'Italy 2026', album: true, folder: 'Italy 2026', items: 18, bytes: 212e6 }),
    { title: '18 photos from “Italy 2026”', reason: 'Removed from the album in your library' });
  assert.deepEqual(leftoverRow({ reason: 'deleted', source: '', album: false, folder: null, items: 6, bytes: 74e6 }),
    { title: '6 photos', reason: 'Deleted from your library. The copies here stay until you remove them' });
  assert.equal(leftoverRow({ reason: 'deleted', source: '', album: false, folder: null, items: 1, bytes: 1 }).title, '1 photo');
  // Locked or rule-hidden copies get a dedicated manual-removal reason (never auto-deleted).
  assert.deepEqual(leftoverRow({ reason: 'locked', source: 'Italy 2026', album: true, folder: 'Italy 2026', items: 1, bytes: 1 }),
    { title: '1 photo from “Italy 2026”', reason: 'Locked or hidden in your library — remove copy from this computer' });
  assert.deepEqual(leftoverRow({ reason: 'locked', source: 'Italy 2026', album: true, folder: 'Italy 2026', items: 3, bytes: 1 }),
    { title: '3 photos from “Italy 2026”', reason: 'Locked or hidden in your library — remove copies from this computer' });
  // HTTP 400 non-disclosure responses ("unavailable") honestly say locked, hidden, or permanently removed.
  assert.deepEqual(leftoverRow({ reason: 'unavailable', source: 'Italy 2026', album: true, folder: 'Italy 2026', items: 1, bytes: 1 }),
    { title: '1 photo from “Italy 2026”', reason: 'Locked, hidden, or permanently removed from your library — remove copy from this computer' });
  assert.deepEqual(leftoverRow({ reason: 'unavailable', source: 'Italy 2026', album: true, folder: 'Italy 2026', items: 3, bytes: 1 }),
    { title: '3 photos from “Italy 2026”', reason: 'Locked, hidden, or permanently removed from your library — remove copies from this computer' });
  assert.equal(leftoverRow({ reason: 'videos', source: 'Italy 2026', album: true, folder: 'Italy 2026', items: 2, bytes: 1 }).title, '2 videos from “Italy 2026”');
});

test('the Albums tab adds one rule per newly checked album and takes out unchecked ones', () => {
  const stars: Rule = { id: 'stars', albums: [], minRating: 4, takenAfter: null, takenBefore: null };
  const rules = [album('italy', 'Italy 2026'), album('kids', 'Kids’ best'), stars];
  const albums = [
    { id: 'italy', name: 'Italy 2026', items: 1_284 },
    { id: 'kids', name: 'Kids’ best', items: 412 },
    { id: 'wedding', name: 'Morgan & Sam’s wedding', items: 2_006 },
  ];
  const next = withAlbums(rules, albums, new Set(['italy', 'wedding']), () => 'new');
  assert.deepEqual(next.map(rule => rule.id), ['rule-italy', 'stars', 'new']);
  assert.deepEqual(next.at(-1), { id: 'new', albums: [{ id: 'wedding', name: 'Morgan & Sam’s wedding' }], minRating: null, takenAfter: null, takenBefore: null });
  assert.equal(albumKept(rules, 'kids'), true);
  assert.equal(albumKept(rules, 'wedding'), false);
});
