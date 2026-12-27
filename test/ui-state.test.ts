import { test } from 'node:test';
import assert from 'node:assert/strict';
import { formatUsd, formatUsdShort, formatBytes, formatMemoryGb, percent, relativeTime, formatWhen, countdown, initials, hostOf, connectionTransport, connectionPath, pathIndicator, mergeServers, platformClass, workloadNames, workloadName, workloadPill, workloadMemoryDetail, fingerprintShort, signInMethods, nearbySignIn, countryOptions, defaultCountry } from '../src/ui-state.ts';
import type { CloudServer, DiscoveredServer } from '../src/server-types.ts';
import { offlineExpiry, verifiedImportCount } from '../src/ui-state.ts';

test('an offline album says how much longer it opens, in words', () => {
  const now = 1_800_000_000_000;
  assert.equal(offlineExpiry(now + 19 * 3_600_000, now), 'Opens offline for about 19 more hours');
  assert.equal(offlineExpiry(now + 80 * 60_000, now), 'Opens offline for about 1 more hour');
  assert.equal(offlineExpiry(now + 39.5 * 60_000, now), 'Opens offline for 39 more minutes');
  assert.equal(offlineExpiry(now + 90_000, now), 'Opens offline for 1 more minute');
  assert.equal(offlineExpiry(now + 20_000, now), 'Offline access is about to end');
  assert.equal(offlineExpiry(now - 5_000, now), 'Offline access is about to end');
});

test('verified import counts exclude duplicates and runs with originals or album work still pending', () => {
  const complete = { runId: 'first', status: 'complete', verified: 2, albumPending: false };
  const incomplete = [
    { ...complete, runId: 'empty', verified: 0 },
    { ...complete, runId: 'album', albumPending: true },
    ...['ready', 'running', 'interrupted', 'cancelled'].map(status => ({ ...complete, runId: status, status })),
  ];
  assert.equal(verifiedImportCount(incomplete), 0);
  assert.equal(verifiedImportCount([...incomplete, complete, complete]), 1);
  assert.equal(verifiedImportCount([...incomplete, complete, { ...complete, runId: 'repeat' }]), 2);
});

test('money renders USD doubles and micro-USD integers without ever printing NaN', () => {
  assert.equal(formatUsd(31.4), '$31.40');
  assert.equal(formatUsd(0), '$0.00');
  assert.equal(formatUsd(-0.001), '$0.00');
  assert.equal(formatUsd(-2.5), '−$2.50');
  assert.equal(formatUsd('12.6'), '$12.60');
  assert.equal(formatUsd(1234.5), '$1,234.50');
  for (const bad of [null, undefined, Number.NaN, Number.POSITIVE_INFINITY, 'abc', {}, []]) assert.equal(formatUsd(bad), '—');
  assert.equal(formatUsdShort(20), '$20');
  assert.equal(formatUsdShort(12.5), '$12.50');
});

test('bytes use decimal units like the server storage report', () => {
  assert.equal(formatBytes(0), '0 bytes');
  assert.equal(formatBytes(1), '1 byte');
  assert.equal(formatBytes(999), '999 bytes');
  assert.equal(formatBytes(1_500), '1.5 kB');
  assert.equal(formatBytes(11_600_000_000), '11.6 GB');
  assert.equal(formatBytes(38_000_000_000), '38 GB');
  assert.equal(formatBytes(640_000_000_000), '640 GB');
  assert.equal(formatBytes(1_000_000_000_000), '1 TB');
  assert.equal(formatBytes(-5), '—');
  assert.equal(formatBytes('x'), '—');
  assert.equal(percent(42e9, 200e9), 21);
  assert.equal(percent(5, 0), 0);
  assert.equal(percent(300, 100), 100);
});

test('relative and absolute times read naturally and never throw on bad input', () => {
  const now = new Date(2026, 10, 3, 10, 44).getTime();
  assert.equal(relativeTime(now - 10_000, now), 'just now');
  assert.equal(relativeTime(now - 2 * 60_000, now), '2 minutes ago');
  assert.equal(relativeTime(new Date(now - 3 * 86_400_000).toISOString(), now), '3 days ago');
  assert.equal(relativeTime(now + 4 * 3_600_000, now), 'in 4 hours');
  assert.equal(relativeTime(null, now), 'never');
  assert.equal(relativeTime('not a date', now), 'never');
  assert.match(formatWhen(now - 60_000, now), /^Today, /);
  assert.match(formatWhen(now - 86_400_000, now), /^Yesterday, /);
  assert.match(formatWhen(new Date(2026, 10, 1, 2, 0).getTime(), now), /^Nov 1, /);
  assert.equal(formatWhen(undefined, now), '—');
  assert.equal(countdown(now + 272_000, now), '4:32');
  assert.equal(countdown(now - 1, now), '0:00');
});

test('initials and hosts are derived defensively', () => {
  assert.equal(initials('AJ'), 'AJ');
  assert.equal(initials('Ada Lovelace'), 'AL');
  assert.equal(initials('ada@example.test'), 'AE');
  assert.equal(initials(''), '?');
  assert.equal(initials(null), '?');
  assert.equal(hostOf('https://photos.home.example/'), 'photos.home.example');
  assert.equal(hostOf('https://tower.local:2283'), 'tower.local:2283');
  assert.equal(hostOf('tower.local'), 'tower.local');
  assert.equal(hostOf(null), '');
  assert.equal(fingerprintShort('3a91ab12cd34c07e'), '3A91…C07E');
  assert.equal(fingerprintShort(null), '');
});

test('connection paths are labelled and only the signed-in candidate is marked current', () => {
  const connections = { instanceId: 'k7', publicUrl: 'https://photos.ajhome.ca', connections: [
    { kind: 'local', uri: 'https://192-168-1-10.k7.frameleaf.net', protocol: 'https', address: '192.168.1.10', port: 2283, local: true, relay: false, ipv6: false, custom: false, dnsRebindingProtection: true, httpsRequired: true, verified: true },
    { kind: 'wan', uri: 'https://70-51-18-204.k7.frameleaf.net:2443', protocol: 'https', address: '70.51.18.204', port: 2443, local: false, relay: false, ipv6: false, custom: false, dnsRebindingProtection: true, httpsRequired: true, verified: true },
    { kind: 'wan', uri: 'https://photos.ajhome.ca', protocol: 'https', address: 'photos.ajhome.ca', port: 443, local: false, relay: true, ipv6: false, custom: true, dnsRebindingProtection: true, httpsRequired: true, verified: false },
    { kind: 'relay', uri: 'https://r.k7.frameleaf.net', protocol: 'https', address: 'r.k7.frameleaf.net', port: 443, local: false, relay: true, ipv6: false, custom: false, dnsRebindingProtection: true, httpsRequired: true, verified: true },
  ] };
  const home = connectionPath(connections, 'https://192-168-1-10.k7.frameleaf.net/');
  assert.equal(home.current, 'local');
  assert.equal(home.currentLabel, 'Home network');
  assert.deepEqual(home.entries.map(entry => [entry.label, entry.current]), [['Home network', true], ['Direct', false], ['Your domain', false], ['Relay', false]]);
  assert.equal(home.entries[1]!.detail, 'public, port 2443');
  const direct = connectionPath(connections.connections, 'https://70-51-18-204.k7.frameleaf.net:2443');
  assert.equal(direct.current, 'direct');
  assert.deepEqual(pathIndicator(direct.current).map(step => step.on), [false, true, false]);
  const relay = connectionPath(connections, 'https://r.k7.frameleaf.net');
  assert.deepEqual(pathIndicator(relay.current).map(step => step.on), [false, false, true]);
  const unknown = connectionPath(connections, 'https://elsewhere.example');
  assert.equal(unknown.current, null);
  assert.equal(unknown.currentLabel, 'Unknown');
  assert.deepEqual(pathIndicator(unknown.current).map(step => step.on), [false, false, false]);
  assert.deepEqual(connectionPath(null, 'https://x').entries, []);
  assert.deepEqual(connectionPath({ connections: [{ bogus: true }] }, null).entries, []);
});

test('cloud servers and Bonjour finds merge by instance id; unlisted finds become Nearby sign-in entries', () => {
  const now = Date.UTC(2026, 10, 3);
  const cloud: CloudServer[] = [
    { instance_id: 'home', name: 'Home library', version: '1.4.2', status: 'linked', role: 'owner', presence: 'online', last_seen_at: new Date(now - 60_000).toISOString(), connections: [{ kind: 'local', uri: 'https://a', verified: true }], remote_entitled: true },
    { instance_id: 'nas', name: 'Parents’ NAS', version: '1.4.1', status: 'linked', role: 'editor', presence: 'online', last_seen_at: null, connections: [{ kind: 'relay', uri: 'https://r', verified: true }], remote_entitled: true },
    { instance_id: 'studio', name: 'Studio Mac mini', version: '1.4.0', status: 'linked', role: 'owner', presence: 'offline', last_seen_at: new Date(now - 3 * 86_400_000).toISOString(), connections: [], remote_entitled: false },
  ];
  const discovered: DiscoveredServer[] = [
    { name: 'Home library', id: 'home', url: 'https://192.168.1.10:2283', host: '192.168.1.10', port: 2283, addresses: ['192.168.1.10'], setup: 'complete', linked: true, cloud: 'available' },
    { name: 'tower', id: 'tower', url: 'http://tower.local:2283', host: 'tower.local', port: 2283, addresses: ['192.168.1.20'], setup: 'complete', linked: false, cloud: 'available' },
    { name: 'fresh', id: 'fresh', url: 'http://fresh.local:2283', host: 'fresh.local', port: 2283, addresses: [], setup: 'needed', linked: false, cloud: 'unavailable' },
  ];
  const merged = mergeServers(cloud, discovered, now);
  assert.deepEqual(merged.map(entry => entry.key), ['cloud:home', 'cloud:nas', 'cloud:studio', 'nearby:tower', 'nearby:fresh']);
  assert.equal(merged[0]!.nearby?.id, 'home');
  assert.equal(merged[0]!.detail, 'Owner · Frameleaf 1.4.2 · on your home network');
  assert.equal(merged[1]!.detail, 'Member · Frameleaf 1.4.1 · away from home, via relay');
  assert.equal(merged[2]!.online, false);
  assert.equal(merged[2]!.pill.label, 'Offline');
  assert.equal(merged[2]!.detail, 'Owner · Frameleaf 1.4.0 · last seen 3 days ago');
  assert.equal(merged[3]!.action, 'sign-in');
  assert.equal(merged[3]!.pill.label, 'Nearby');
  assert.equal(merged[3]!.detail, 'Found on this network · not linked to your account yet');
  assert.equal(merged[4]!.action, 'setup');
  assert.deepEqual(mergeServers(null, null), []);
  assert.equal(mergeServers([], discovered).length, 3);
  assert.equal(mergeServers([{ instance_id: 'x', name: 'x' }], [{ id: '', name: 'blank', url: '', host: '', port: 0, addresses: [], setup: 'complete', linked: false, cloud: 'unavailable' }]).length, 1);
});

test('platform classes and worker pills are derived from strings only', () => {
  assert.equal(platformClass('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605'), 'platform-mac');
  assert.equal(platformClass('Mozilla/5.0 (Windows NT 10.0; Win64; x64)'), 'platform-windows');
  assert.equal(platformClass('Mozilla/5.0 (X11; Linux x86_64)'), 'platform-linux');
  assert.equal(platformClass(''), 'platform-linux');
  assert.deepEqual(workloadPill('ready'), { label: 'Ready', tone: 'ok', detail: 'Ready to help' });
  assert.equal(workloadPill('disabled').label, 'Off');
  assert.deepEqual(workloadPill('pinned'), { label: 'Server', tone: 'off', detail: 'Not set to run on computers' });
  assert.deepEqual(workloadPill('pro-gpu-required'), { label: 'Pro GPU', tone: 'off', detail: 'Requires optional Pro GPU pack' });
  assert.equal(workloadPill('mystery').label, 'mystery');

  const GIB = 1024 ** 3;
  assert.equal(formatMemoryGb(32 * GIB), '32 GB');
  assert.equal(formatMemoryGb(24 * GIB), '24 GB');
  assert.equal(formatMemoryGb(1.5 * GIB), '1.5 GB');
  assert.equal(formatMemoryGb(512 * 1024 ** 2), '512 MB');
  assert.equal(formatMemoryGb(-1), '—');
  assert.deepEqual(
    workloadPill('unsupported', {
      reason: 'insufficient-memory',
      requiredMemoryBytes: 28 * GIB,
      deviceMemoryBytes: 24 * GIB,
      deviceTotalMemoryBytes: 32 * GIB,
    }),
    {
      label: 'Needs more memory',
      tone: 'off',
      detail: 'Needs 28 GB · this computer has 24 GB usable (32 GB total)',
    },
  );
  assert.equal(
    workloadMemoryDetail({
      reason: 'insufficient-memory',
      requiredMemoryBytes: 16 * GIB,
      deviceMemoryBytes: 12 * GIB,
      deviceTotalMemoryBytes: 12 * GIB,
    }),
    'Needs 16 GB · this computer has 12 GB usable',
  );
  for (const key of [
    'clip', 'ocr', 'face', 'enrichment', 'description',
    'face-eye-score', 'animal-detect', 'animal-embed', 'nsfw-detection',
    'inpaint', 'scan-split', 'video-moment-captions', 'subject-matte',
    'voice-cleanup', 'music-gen', 'speech-transcribe', 'speech-translate',
    'assistant-plan', 'restoration-faithful', 'restoration-creative',
    'photo-repair', 'colourise', 'interpolation', 'generative-edit', 'semantic-mask', 'object-removal',
  ]) {
    assert.ok(Object.hasOwn(workloadNames, key), `missing display name for ${key}`);
    assert.notEqual(workloadName(key), key, `display name for ${key} should be human-readable`);
  }
});

test('connection transport reflects the server URL', () => {
  assert.equal(connectionTransport('http://127.0.0.1:2283'), 'Unencrypted connection');
  assert.equal(connectionTransport('https://photos.example.com'), 'Encrypted connection');
  assert.equal(connectionTransport(''), 'Connection type unknown');
  assert.equal(connectionTransport('ftp://photos.example.com'), 'Connection type unknown');
});

test('sign-in methods follow the server: Frameleaf only when linked, OAuth by its name', () => {
  const base = { frameleafSignIn: true, linked: true, passwordLogin: true, oauth: false, oauthButtonText: '' };
  assert.deepEqual(signInMethods(base), { frameleaf: true, password: true, oauth: '' });
  assert.deepEqual(signInMethods({ ...base, linked: false }), { frameleaf: false, password: true, oauth: '' });
  assert.deepEqual(signInMethods({ ...base, passwordLogin: false, oauth: true, oauthButtonText: ' Authentik ' }), { frameleaf: true, password: false, oauth: 'Authentik' });
  assert.equal(signInMethods({ ...base, oauth: true }).oauth, 'Sign in with single sign-on');
  assert.equal(nearbySignIn({ linked: true, setup: 'needed' }), 'Frameleaf or its own sign-in');
  assert.equal(nearbySignIn({ linked: false, setup: 'complete' }), 'Its own sign-in');
  assert.equal(nearbySignIn({ linked: false, setup: 'needed' }), 'New server');
});

test('the country picker names real places and starts at the person’s region', () => {
  const options = countryOptions('en-CA');
  const codes = options.map(option => option.code);
  assert.ok(codes.includes('CA') && codes.includes('FR') && codes.includes('JP'));
  for (const fake of ['EU', 'UN', 'ZZ', 'AA']) assert.ok(!codes.includes(fake), fake);
  assert.ok(options.length > 200);
  assert.equal(options.find(option => option.code === 'DE')?.name, 'Germany');
  assert.equal(defaultCountry('en-CA'), 'CA');
  assert.equal(defaultCountry('fr'), 'FR');
  assert.equal(defaultCountry('not a locale!'), 'US');
});

test('a folder imported in several batches shows the progress of the whole import', async () => {
  const { importProgress, importProgressText } = await import('../src/ui-state.ts');
  const { readFileSync } = await import('node:fs');
  // The second batch of a 25,001-file folder: the batch has done 2,000 of its 10,000.
  const job = { completed: 2000, total: 10_000, overall: { total: 25_001, completed: 12_000, totalBytes: 9_000_000_000, completedBytes: 3_100_000_000 } };
  assert.deepEqual(importProgress(job), { completed: 12_000, total: 25_001, bytes: { completed: 3_100_000_000, total: 9_000_000_000 } });
  assert.match(importProgressText(job), /^12,000 of 25,001 copies confirmed · \S+ GB of \S+ GB$/);
  // An ordinary import has one batch and shows it, as before.
  const single = { completed: 3, total: 40 };
  assert.deepEqual(importProgress(single), { completed: 3, total: 40, bytes: null });
  assert.equal(importProgressText({ ...single, overall: null }), '3 of 40 copies confirmed');
  // The totals never fall below what is already done (the folder changed during the import).
  assert.deepEqual(importProgress({ completed: 1, total: 1, overall: { total: 10, completed: 12, totalBytes: 5, completedBytes: 8 } }), { completed: 12, total: 12, bytes: { completed: 8, total: 8 } });
  assert.deepEqual(importProgress({ completed: 1, total: 2, overall: { total: 0, completed: 0, totalBytes: 0, completedBytes: 0 } }), { completed: 1, total: 2, bytes: null });
  // Both pages that show an import use it for the counts and for the bar.
  for (const page of ['../src/pages/Overview.svelte', '../src/PhotoSources.svelte']) {
    const source = readFileSync(new URL(page, import.meta.url), 'utf8');
    assert.match(source, /\$\{importProgressText\(job\)\}/, page);
    assert.match(source, /\{@const progress = importProgress\(job\)\}<span class="progress" role="progressbar" aria-valuenow=\{percent\(progress\.completed, progress\.total\)\}/, page);
    assert.doesNotMatch(source, /percent\(job\.completed, job\.total\)/, page);
  }
  // The batches of one import are one history entry: the backend files them under the import's id.
  const history = readFileSync(new URL('../src-tauri/src/source_import/history.rs', import.meta.url), 'utf8');
  assert.match(history, /run_id:\s*import\.map_or_else\(\|\|\s*manifest\.id\.clone\(\),\s*\|import\|\s*import\.id\.clone\(\)\)/);
});
