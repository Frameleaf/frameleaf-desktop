// FL-868: Keep offline. What the page says, from the status the backend works out
// (src-tauri/src/keep_offline.rs). Copy follows the approved FL-800 mock.
import { formatBytes } from './ui-state.ts';

export type OfflineState = 'off' | 'checking' | 'ready' | 'filling' | 'paused' | 'nospace' | 'away';
export type RuleKind = 'album' | 'rating' | 'dates';
export type AlbumRef = { id: string; name: string };
/** A rule as it is saved. Each rule keeps one album, a star rating and up, or a date range. */
export type Rule = { id: string; albums: AlbumRef[]; minRating: number | null; takenAfter: string | null; takenBefore: string | null };
export type RuleView = Rule & { kind: RuleKind; label: string; items: number | null; bytes: number | null };
export type LeftoverReason = 'rule' | 'videos' | 'left' | 'deleted' | 'locked' | 'unavailable';
export type Leftover = { reason: LeftoverReason; source: string; album: boolean; folder: string | null; items: number; bytes: number };
export type OfflineStatus = {
  state: OfflineState; rules: RuleView[]; includeVideos: boolean; version: 'original' | 'edited';
  target: string; disk: string; items: number; bytes: number; videoBytes: number;
  copiedItems: number; copiedBytes: number; free: number | null; total: number | null;
  secondsLeft: number | null; leftovers: Leftover[]; leftoverKey: string; code: string | null;
};
export type AlbumChoice = { id: string; name: string; items: number };
export type Tone = 'ok' | 'wait' | 'off' | 'bad';

const count = (n: number, one = 'photo or video', many = 'photos and videos') => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

/** The page's pill, in the toolbar. */
export function pagePill(status: Pick<OfflineStatus, 'state' | 'items' | 'copiedItems'>): [Tone, string] {
  switch (status.state) {
    case 'filling': return ['wait', `Copying ${status.copiedItems.toLocaleString('en-US')} of ${status.items.toLocaleString('en-US')}`];
    case 'nospace': return ['bad', 'Not enough space'];
    case 'away': return ['off', 'Away from home'];
    case 'off': return ['off', 'Off'];
    case 'paused': return ['off', 'Paused'];
    case 'checking': return ['wait', 'Checking'];
    default: return ['ok', 'Up to date'];
  }
}

/** The second line of a rule's row. */
export function ruleLine(rule: Pick<RuleView, 'items' | 'bytes'>): string {
  if (rule.items === null || rule.bytes === null) return 'Counting…';
  return `${count(rule.items, 'photo or video')} · ${formatBytes(rule.bytes)}`;
}

/** The three tiles under "Where and how much", from what is still to copy and the disk's space. */
export function estimate(status: Pick<OfflineStatus, 'bytes' | 'copiedBytes' | 'free' | 'total'>) {
  const remaining = Math.max(0, status.bytes - status.copiedBytes);
  if (status.free === null) return { needs: status.bytes, free: null, left: null, fits: true, short: 0 };
  // Copying stops before the disk passes 95% full, so the last 5% isn't counted as room.
  const allowed = status.free - (status.total ?? 0) * 0.05;
  return { needs: status.bytes, free: status.free, left: status.free - remaining, fits: remaining <= allowed, short: Math.max(0, remaining - allowed) };
}

/** What the Add Rule sheet says the new rule adds. */
export function addsLine(preview: { items: number; bytes: number }, status: Pick<OfflineStatus, 'bytes' | 'copiedBytes' | 'free' | 'total'>): string {
  const { left } = estimate(status);
  const after = left === null ? null : left - preview.bytes;
  const where = after === null ? '' : after > 0 ? ` · ${formatBytes(after)} left on this disk afterwards` : ' · doesn’t fit on this disk';
  return `Adds ${count(preview.items)} · ${formatBytes(preview.bytes)}${where}`;
}

/** "about 40 minutes", from seconds. */
export function about(seconds: number): string {
  if (seconds < 60) return 'less than a minute';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `about ${minutes} ${minutes === 1 ? 'minute' : 'minutes'}`;
  const hours = Math.round(minutes / 60);
  return `about ${hours} ${hours === 1 ? 'hour' : 'hours'}`;
}

/** The progress row while copying, or after Pause. */
export function filling(status: OfflineStatus): { title: string; line: string; percent: number } {
  const percent = status.bytes > 0 ? Math.min(100, Math.round((status.copiedBytes / status.bytes) * 100)) : 0;
  const done = `${formatBytes(status.copiedBytes)} of ${formatBytes(status.bytes)}`;
  const of = `${status.copiedItems.toLocaleString('en-US')} of ${count(status.items)}`;
  if (status.state === 'paused') return { title: `Paused at ${of}`, line: `${done}. Copying carries on when you resume.`, percent };
  const time = status.secondsLeft === null ? '' : ` · ${about(status.secondsLeft)} left on this network`;
  return { title: `Copying ${of}`, line: `${done}${time}. Quit any time; it carries on.`, percent };
}

/** A "No longer in your rules" row: what it is and why it is there. */
export function leftoverRow(leftover: Leftover): { title: string; reason: string } {
  const photos = count(leftover.items, 'photo', 'photos');
  switch (leftover.reason) {
    case 'rule':
      return leftover.album
        ? { title: `Album “${leftover.source}”`, reason: 'You took this album out of your rules' }
        : { title: leftover.source, reason: 'You took this rule out of your rules' };
    case 'videos':
      return { title: `${count(leftover.items, 'video', 'videos')} from “${leftover.source}”`, reason: 'You turned off Include videos' };
    case 'left':
      return leftover.album
        ? { title: `${photos} from “${leftover.source}”`, reason: 'Removed from the album in your library' }
        : { title: `${photos} from “${leftover.source}”`, reason: 'No longer match this rule in your library' };
    case 'locked':
      return {
        title: `${photos} from “${leftover.source}”`,
        reason: leftover.items === 1
          ? 'Locked or hidden in your library — remove copy from this computer'
          : 'Locked or hidden in your library — remove copies from this computer',
      };
    case 'unavailable':
      return {
        title: `${photos} from “${leftover.source}”`,
        reason: leftover.items === 1
          ? 'Locked, hidden, or permanently removed from your library — remove copy from this computer'
          : 'Locked, hidden, or permanently removed from your library — remove copies from this computer',
      };
    default:
      return { title: photos, reason: 'Deleted from your library. The copies here stay until you remove them' };
  }
}

/** The rule list after the Albums tab of the sheet: one rule per checked album; an unchecked album's rule goes. */
export function withAlbums(rules: Rule[], albums: AlbumChoice[], checked: Set<string>, newId: () => string): Rule[] {
  const kept = new Set(rules.flatMap(rule => rule.albums.length === 1 ? [rule.albums[0]!.id] : []));
  const next = rules.filter(rule => rule.albums.length !== 1 || checked.has(rule.albums[0]!.id));
  for (const album of albums) {
    if (checked.has(album.id) && !kept.has(album.id)) next.push({ id: newId(), albums: [{ id: album.id, name: album.name }], minRating: null, takenAfter: null, takenBefore: null });
  }
  return next;
}

/** Whether an album already has its own rule. */
export function albumKept(rules: Rule[], id: string): boolean {
  return rules.some(rule => rule.albums.length === 1 && rule.albums[0]!.id === id);
}
