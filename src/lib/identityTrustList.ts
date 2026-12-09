// Source Kit 0.1.0 — anchors CAWG recognizes for identity signatures
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * identityTrustList — the anchors CAWG recognizes for an identity signature.
 *
 * CAWG evaluates identity against its own trust configuration, separate from
 * the trust list used for the claim signature. Under the interim model in
 * force until 31 March 2027 an X.509 identity signature is recognized when
 * its issuer chains to either:
 *
 *   • the Mozilla root store with the Email (S/MIME) trust bit, or
 *   • the IPTC Origin Verified News Publishers List.
 *
 * A certificate carrying the document-signing purpose needs no anchor at
 * all: the specification requires that purpose to be accepted and names no
 * trust anchors for it.
 *
 * Anchors are pinned by SHA-256 over the certificate DER, the same shape as
 * tsaTrustList. The pinned array below ships EMPTY on purpose: a fingerprint
 * is only ever computed from a published list, never written by hand, and
 * the published lists are fetched at runtime by refreshIdentityAnchors.
 * Until one is fetched, every issuer reads as self-asserted — which is the
 * honest report, not a failure.
 *
 * Mozilla's S/MIME roots are not fetched here. The list is large, it is not
 * published as one file, and iOS already carries an equivalent store; the
 * system evaluation is the right source for it and needs a native call this
 * module deliberately does not fake.
 */

import * as FileSystem from 'expo-file-system/legacy';
import { sha256 } from '@noble/hashes/sha256';
import { base64ToBytes, bytesToHex, utf8ToBytes } from './bytes';
import { readTlv } from './x509';

const CACHE_FILE = `${FileSystem.documentDirectory}identity-anchors.json`;
const FETCH_TIMEOUT_MS = 15_000;

/** Extended key purposes CAWG names for an X.509 identity signature. */
export const OID_KP_EMAIL_PROTECTION = '2b06010505070304'; // 1.3.6.1.5.5.7.3.4
export const OID_KP_DOCUMENT_SIGNING = '2b06010505070324'; // 1.3.6.1.5.5.7.3.36

export interface AnchorList {
  id: string;
  /** Shown to a person as the reason a certificate is recognized. */
  name: string;
  url: string;
  /**
   * SHA-256 (lowercase hex) of list files known good when this release
   * was made, computed from the published file, never typed by hand. A
   * fetched file matching one is adopted at once. Optional: a list that
   * matches none is not refused (that would break every device the day the
   * publisher adds a newsroom), it goes through the change rule in
   * decideAnchorUpdate instead.
   */
  expectedSha256?: readonly string[];
}

export const ANCHOR_LISTS: AnchorList[] = [
  {
    id: 'iptc-publishers',
    name: 'IPTC Origin Verified News Publishers List',
    url: 'https://trust.iptc.org/anchor-list.pem',
  },
];

export interface PinnedAnchor {
  /** SHA-256 of the certificate DER, lowercase hex. */
  certSha256: string;
  /** The list it came from. */
  listId: string;
}

/**
 * Anchors compiled into the app. Empty: see the header — fingerprints come
 * from a published list, and no list is bundled.
 */
export const PINNED_IDENTITY_ANCHORS: PinnedAnchor[] = [];

interface AnchorCache {
  listId: string;
  fetchedAt: string;
  fingerprints: string[];
  /** SHA-256 of the list file these fingerprints came from (absent in caches written before 0.26). */
  listSha256?: string;
  /** A fetched list held back by decideAnchorUpdate, waiting to be seen again. */
  pending?: PendingList | null;
}

interface PendingList {
  listSha256: string;
  fingerprints: string[];
  firstSeenAt: string;
}

/** Bounds on a list file. The IPTC list carries tens of anchors. */
const MAX_LIST_BYTES = 2 * 1024 * 1024;
const MAX_ANCHORS = 1000;
/**
 * How long a list that adds anchors must keep being served before it is
 * adopted. One interception, or one bad push, does not outlast a day of
 * re-fetches; a real publisher update does.
 */
export const ANCHOR_HOLD_MS = 24 * 60 * 60 * 1000;

let cached: AnchorCache[] | null = null;

async function readCache(): Promise<AnchorCache[]> {
  if (cached) return cached;
  try {
    const info = await FileSystem.getInfoAsync(CACHE_FILE);
    if (info.exists) {
      const parsed = JSON.parse(await FileSystem.readAsStringAsync(CACHE_FILE)) as unknown;
      if (Array.isArray(parsed)) {
        cached = parsed.filter(
          (e): e is AnchorCache =>
            !!e &&
            typeof (e as AnchorCache).listId === 'string' &&
            typeof (e as AnchorCache).fetchedAt === 'string' &&
            Array.isArray((e as AnchorCache).fingerprints) &&
            (e as AnchorCache).fingerprints.every((f) => typeof f === 'string'),
        );
        return cached;
      }
    }
  } catch {
    // A damaged cache is the same as no cache: nothing is recognized, which
    // fails toward self-asserted rather than toward a false Trusted.
  }
  cached = [];
  return cached;
}

/** Splits a PEM bundle into DER certificates. Ignores anything else in it. */
export function pemBundleToDer(text: string): Uint8Array[] {
  const out: Uint8Array[] = [];
  const re = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    try {
      out.push(base64ToBytes(m[1].replace(/\s+/g, '')));
    } catch {
      // One unreadable block does not spoil the list.
    }
  }
  return out;
}

export interface AnchorListState {
  list: AnchorList;
  count: number;
  /** ISO-8601, or null when the list has never been fetched on this device. */
  fetchedAt: string | null;
  /**
   * SHA-256 of the list file in use, lowercase hex, or null when none is
   * held (or the cache predates the field). Shown so a desk can compare it
   * with the publisher's out of band.
   */
  listSha256: string | null;
  /** When a newer list that adds anchors was first seen and is being held back; null when none is. */
  pendingSince: string | null;
}

/**
 * What to do with a freshly fetched list, given what the device holds.
 * Pure, so it can be tested without a network or a file system.
 *
 *   adopt   use it now: the first list this device has seen; a list that
 *           only removes anchors (fails toward self-asserted); a list whose
 *           hash this release names; or the same file again at least
 *           ANCHOR_HOLD_MS after it was first seen
 *   hold    it ADDS anchors to a list already held: keep the old list and
 *           remember this one, adopting it if it is still served a day on
 *   same    byte-identical to the list in use
 *
 * Why additions wait: an added anchor is the only change that can turn a
 * stranger's certificate into "recognized". TLS to trust.iptc.org already
 * authenticates the server; the hold covers what TLS does not, a
 * short-lived interception or a bad push, without ever refusing a real
 * update. It does not defend against a publisher compromised for days; the
 * exposed listSha256 is for that.
 */
export function decideAnchorUpdate(
  current: { listSha256?: string; fingerprints: readonly string[]; pending?: PendingList | null } | null,
  fetched: { listSha256: string; fingerprints: readonly string[] },
  nowMs: number,
  expectedSha256: readonly string[] = [],
): 'adopt' | 'hold' | 'same' {
  if (current?.listSha256 === fetched.listSha256) return 'same';
  if (expectedSha256.includes(fetched.listSha256)) return 'adopt';
  if (!current || current.fingerprints.length === 0) return 'adopt';
  const held = new Set(current.fingerprints);
  const adds = fetched.fingerprints.some((f) => !held.has(f));
  if (!adds) return 'adopt';
  const p = current.pending;
  if (p && p.listSha256 === fetched.listSha256) {
    const since = Date.parse(p.firstSeenAt);
    if (Number.isFinite(since) && nowMs - since >= ANCHOR_HOLD_MS) return 'adopt';
  }
  return 'hold';
}

/**
 * Parses a fetched list into unique fingerprints, refusing what cannot be
 * a real anchor list: oversized, no certificates, more than MAX_ANCHORS, or
 * a block that is not a single DER SEQUENCE. Throws with a plain reason.
 */
export function parseAnchorList(name: string, text: string): { listSha256: string; fingerprints: string[] } {
  const bytes = utf8ToBytes(text);
  if (bytes.length > MAX_LIST_BYTES) throw new Error(`${name} is larger than any anchor list should be; kept the list already held.`);
  const ders = pemBundleToDer(text);
  if (ders.length === 0) throw new Error(`${name} returned no certificates.`);
  if (ders.length > MAX_ANCHORS) throw new Error(`${name} returned ${ders.length} certificates, more than any anchor list should; kept the list already held.`);
  for (const d of ders) {
    let ok = false;
    try { const t = readTlv(d, 0); ok = t.tag === 0x30 && t.next === d.length; } catch { ok = false; }
    if (!ok) throw new Error(`${name} contains a block that is not a certificate; kept the list already held.`);
  }
  const fingerprints = [...new Set(ders.map((d) => bytesToHex(sha256(d))))];
  return { listSha256: bytesToHex(sha256(bytes)), fingerprints };
}

/** What Settings shows: which lists are carried, and how old each one is. */
export async function identityAnchorState(): Promise<AnchorListState[]> {
  const entries = await readCache();
  return ANCHOR_LISTS.map((list) => {
    const hit = entries.find((e) => e.listId === list.id);
    const pinned = PINNED_IDENTITY_ANCHORS.filter((a) => a.listId === list.id).length;
    return {
      list,
      count: (hit?.fingerprints.length ?? 0) + pinned,
      fetchedAt: hit?.fetchedAt ?? null,
      listSha256: hit?.listSha256 ?? null,
      pendingSince: hit?.pending?.firstSeenAt ?? null,
    };
  });
}

/**
 * Fetches a published anchor list and caches the fingerprints it yields,
 * subject to decideAnchorUpdate. Returns what the device now holds (which
 * is the previous list when the new one is held back; pendingSince says
 * so). Throws with a plain-English reason, so the button that calls it can
 * say what went wrong. `fetchFn` is injectable for tests.
 */
export async function refreshIdentityAnchors(
  listId = 'iptc-publishers',
  fetchFn: typeof fetch = fetch,
  nowMs: number = Date.now(),
): Promise<AnchorListState> {
  const list = ANCHOR_LISTS.find((l) => l.id === listId);
  if (!list) throw new Error(`No anchor list called ${listId}.`);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
  let text: string;
  try {
    const res = await fetchFn(list.url, { signal: ctrl.signal });
    if (!res.ok) throw new Error(`${list.name} answered HTTP ${res.status}.`);
    text = await res.text();
  } catch (e) {
    if (e instanceof Error && e.name === 'AbortError') {
      throw new Error(`${list.name} did not answer in time.`);
    }
    throw e;
  } finally {
    clearTimeout(timer);
  }
  const fetched = parseAnchorList(list.name, text);
  const all = await readCache();
  const current = all.find((e) => e.listId === list.id) ?? null;
  const nowIso = new Date(nowMs).toISOString();
  const decision = decideAnchorUpdate(current, fetched, nowMs, list.expectedSha256);
  let entry: AnchorCache;
  if (decision === 'adopt') {
    entry = { listId: list.id, fetchedAt: nowIso, fingerprints: fetched.fingerprints, listSha256: fetched.listSha256, pending: null };
  } else if (decision === 'same') {
    entry = { ...current!, fetchedAt: nowIso, pending: null };
  } else {
    // Held: the list in use stays. refreshDue checks back once the hold
    // has run, not on every open.
    const keep = current!.pending?.listSha256 === fetched.listSha256 ? current!.pending! : null;
    entry = {
      ...current!,
      fetchedAt: nowIso,
      pending: keep ?? { listSha256: fetched.listSha256, fingerprints: fetched.fingerprints, firstSeenAt: nowIso },
    };
  }
  const entries = all.filter((e) => e.listId !== list.id);
  entries.push(entry);
  cached = entries;
  await FileSystem.writeAsStringAsync(CACHE_FILE, JSON.stringify(entries));
  return {
    list,
    count: entry.fingerprints.length,
    fetchedAt: entry.fetchedAt,
    listSha256: entry.listSha256 ?? null,
    pendingSince: entry.pending?.firstSeenAt ?? null,
  };
}

const defaultWhen = (iso: string): string => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
};
const HOLD_HOURS = Math.round(ANCHOR_HOLD_MS / 3_600_000);

/**
 * The alert after a manual list refresh. Names the list in use and, when a
 * newer list that adds anchors is being held back (refreshIdentityAnchors),
 * says so: otherwise "updated" would read as "the new anchors apply now".
 */
export function anchorListUpdatedMessage(state: AnchorListState, when: (iso: string) => string = defaultWhen): string {
  const base = `${state.list.name}: ${state.count} anchors in use.`;
  if (!state.pendingSince) return base;
  return `${base} A newer list that adds anchors arrived ${when(state.pendingSince)}. It is held for ${HOLD_HOURS} hours and used only if the same file is still being served then.`;
}

/**
 * One small line per list for the certificate screen: what is in use, and
 * its SHA-256, so a desk can compare it with the publisher's out of band.
 */
export function anchorListDetailLine(state: AnchorListState, when: (iso: string) => string = defaultWhen): string {
  if (!state.fetchedAt) return `${state.list.name}: not fetched on this device yet.`;
  const parts = [`${state.list.name}: ${state.count} anchors`];
  if (state.listSha256) parts.push(`list SHA-256 ${state.listSha256}`);
  if (state.pendingSince) {
    const until = new Date(Date.parse(state.pendingSince) + ANCHOR_HOLD_MS);
    parts.push(`a newer list is held until ${Number.isNaN(until.getTime()) ? 'a day after it arrived' : when(until.toISOString())}`);
  }
  return `${parts.join(' · ')}.`;
}

/**
 * Whether ensureIdentityAnchors should fetch: never fetched, over a week
 * old, or holding a pending list that is now old enough to be confirmed.
 */
export function refreshDue(state: Pick<AnchorListState, 'fetchedAt' | 'pendingSince'>, nowMs: number): boolean {
  const age = state.fetchedAt ? nowMs - Date.parse(state.fetchedAt) : Infinity;
  if (!(age < STALE_AFTER_MS)) return true;
  if (state.pendingSince) {
    const held = nowMs - Date.parse(state.pendingSince);
    if (!(held < ANCHOR_HOLD_MS)) return true;
  }
  return false;
}

/**
 * The list recognizing any certificate in `chainFingerprints`, or null.
 * Fingerprints are SHA-256 over each certificate's DER, signer first.
 */
export async function anchorListFor(chainFingerprints: string[]): Promise<AnchorList | null> {
  if (chainFingerprints.length === 0) return null;
  const seen = new Set(chainFingerprints.map((f) => f.toLowerCase()));
  const pinned = PINNED_IDENTITY_ANCHORS.find((a) => seen.has(a.certSha256));
  if (pinned) return ANCHOR_LISTS.find((l) => l.id === pinned.listId) ?? null;
  for (const entry of await readCache()) {
    if (entry.fingerprints.some((f) => seen.has(f.toLowerCase()))) {
      return ANCHOR_LISTS.find((l) => l.id === entry.listId) ?? null;
    }
  }
  return null;
}

/** A week. Published anchor lists change on the order of months, and a
 *  device a week behind is not wrong about anything that matters. */
const STALE_AFTER_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * Refreshes any list this device has never fetched or last fetched over a
 * week ago, and reports what it holds either way.
 *
 * Without a list every certificate reads as self-asserted — including one a
 * recognized publisher genuinely issued. That is a statement about this
 * device's knowledge dressed up as a statement about the certificate, and
 * leaving it to a button meant most devices never got past it.
 *
 * So the fetch happens where it can matter: opening the certificate screen,
 * and importing a certificate. Not at launch, and never for someone who has
 * nothing to check. What leaves the phone is a plain GET for a public file,
 * identical from every device — no capture, no identity, no location. A
 * failure is silent here because the caller is not a button: the screen
 * shows what the device holds, and holding nothing is a state it already
 * states plainly.
 */
export async function ensureIdentityAnchors(): Promise<AnchorListState[]> {
  const now = Date.now();
  const current = await identityAnchorState();
  await Promise.all(
    current.map(async (state) => {
      if (!refreshDue(state, now)) return;
      try {
        await refreshIdentityAnchors(state.list.id);
      } catch {
        // Offline, or the list did not answer. The screen reports what the
        // device actually holds, which is the honest thing to report.
      }
    }),
  );
  return identityAnchorState();
}
