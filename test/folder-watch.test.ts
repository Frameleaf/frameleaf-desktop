import assert from 'node:assert/strict';
import { test } from 'node:test';
import { destination, folderIcon, folderRow, pagePill, serverBanner, type WatchedFolder } from '../src/folder-watch.ts';

const folder = (overrides: Partial<WatchedFolder> = {}): WatchedFolder => ({
  slot: 'photo-source-copy', id: 'a', name: 'Pictures', path: '/Users/taylor/Pictures', album: null,
  status: 'watching', reason: null, drive: null, files: 18_402, view: null, ...overrides,
});

test('each folder row says one of the five states from the mock, with one pill', () => {
  assert.deepEqual(folderRow(folder()), { tone: 'ok', pill: 'Watching', line: 'Up to date · 18,402 photos and videos', fix: null, progress: null });
  const uploading = folderRow(folder({ status: 'uploading', view: { state: 'copying', total: 1_212, completed: 340, logicalBytes: 0, code: null } }));
  assert.equal(uploading.pill, 'Uploading');
  assert.equal(uploading.line, 'Uploading 340 of 1,212');
  assert.deepEqual(uploading.progress, { percent: 28, left: '872 to go' });
  assert.equal(folderRow(folder({ status: 'waiting', reason: 'server' })).line, 'Your server can’t be reached. New photos are noted and upload when it’s back.');
  assert.equal(folderRow(folder({ status: 'waiting', reason: 'server' })).pill, 'Waiting for server');
  assert.equal(folderRow(folder({ status: 'waiting', reason: 'battery' })).line, 'This computer is on battery. New photos are noted and upload when it’s plugged in.');
  assert.equal(folderRow(folder({ status: 'waiting', reason: 'battery' })).pill, 'Waiting');
  assert.equal(folderRow(folder({ status: 'paused' })).line, 'Paused by you. New photos are noted and wait until you resume.');
});

test('a folder that needs you offers exactly one fix', () => {
  const drive = folderRow(folder({ status: 'needs-you', reason: 'drive', drive: 'Archive SSD' }));
  assert.equal(drive.pill, 'Needs you');
  assert.equal(drive.tone, 'bad');
  assert.equal(drive.line, 'The drive “Archive SSD” isn’t connected. Nothing is lost; backing up carries on when it’s back.');
  assert.deepEqual(drive.fix, { label: 'Show Me Where It Was', action: 'show' });
  assert.deepEqual(folderRow(folder({ status: 'needs-you', reason: 'access' })).fix, { label: 'Give Access…', action: 'access' });
  assert.deepEqual(folderRow(folder({ status: 'needs-you', reason: 'other' })).fix, { label: 'Try Again', action: 'resume' });
  for (const status of ['watching', 'uploading', 'waiting', 'paused'] as const) assert.equal(folderRow(folder({ status })).fix, null);
});

test('a folder removed on the server says so and offers nothing but Remove', () => {
  const row = folderRow(folder({ status: 'needs-you', reason: 'revoked' }));
  assert.equal(row.pill, 'Needs you');
  assert.equal(row.line, 'This folder was removed from Frameleaf on your server. Copies already there stay.');
  assert.equal(row.fix, null);
});

test('the toolbar pill and the server banner follow every folder', () => {
  assert.deepEqual(pagePill([]), ['off', 'No folders yet']);
  const three = [folder(), folder({ slot: 'b', status: 'needs-you', reason: 'drive' }), folder({ slot: 'c' })];
  assert.deepEqual(pagePill(three), ['bad', '1 folder needs you']);
  assert.deepEqual(pagePill([folder(), folder({ slot: 'b', status: 'paused' })]), ['off', '1 folder paused']);
  assert.deepEqual(pagePill([folder({ status: 'paused' })]), ['off', 'Paused']);
  assert.deepEqual(pagePill([folder(), folder({ slot: 'b' })]), ['ok', 'Watching']);
  assert.equal(serverBanner(three), false);
  assert.equal(serverBanner([folder({ status: 'waiting', reason: 'server' })]), true);
  assert.equal(serverBanner([folder({ status: 'waiting', reason: 'metered' })]), false);
});

test('where photos go and which icon a folder gets', () => {
  assert.equal(destination({ album: null }), 'To your library');
  assert.equal(destination({ album: 'Camera dumps' }), 'To your library and the album “Camera dumps”');
  assert.equal(folderIcon('/Volumes/Archive SSD/Camera dumps'), 'drive');
  assert.equal(folderIcon('E:\\Camera dumps'), 'drive');
  assert.equal(folderIcon('C:\\Users\\Taylor\\Pictures'), 'folder');
});

test('no queue, hash, job or run wording in the copy', () => {
  const lines = (['watching', 'uploading', 'waiting', 'needs-you', 'paused'] as const)
    .flatMap(status => [null, 'server', 'metered', 'battery', 'drive', 'access', 'unregistered', 'revoked', 'other'].map(reason => folderRow(folder({ status, reason: reason as WatchedFolder['reason'] }))))
    .flatMap(row => [row.line, row.pill, row.fix?.label ?? '']);
  for (const line of lines) assert.doesNotMatch(line, /\b(queue|hash|job|run)s?\b/i);
});
