// Source Kit 0.1.0 — openTimestamps network client
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * OpenTimestamps network client. Accountless; the only thing that leaves the
 * device is a 32-byte SHA-256 digest. When every calendar is unreachable the
 * digest waits in the on-device queue and the wait is recorded as
 * queueDelayMs; capture is not blocked on it.
 *
 * Block headers are the exception to "only a digest leaves": the request
 * names a block height, which dates the capture to within a block. That
 * fetch is never automatic; see fetchVerifiedBlockHeader.
 */

import { sha256 } from '@noble/hashes/sha256';
import { OTS_CALENDARS, ensureDetachedReceipt } from './ots';
import { bytesToHex, hexToBytes } from './bytes';

const SUBMIT_TIMEOUT_MS = 6000;
const UPGRADE_TIMEOUT_MS = 8000;

type FetchFn = typeof fetch;

async function withTimeout<T>(p: (signal: AbortSignal) => Promise<T>, ms: number): Promise<T | null> {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    return await p(ctl.signal);
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

export interface OtsSubmitResult {
  calendar: string;
  receipt: Uint8Array;
}

/**
 * Submits `digest` to every calendar concurrently; returns the receipts
 * that parse and commit to this digest. Empty array when fully offline.
 */
export async function submitDigestToCalendars(
  digest: Uint8Array,
  calendarUrls: string[] = OTS_CALENDARS,
  fetchFn: FetchFn = fetch
): Promise<OtsSubmitResult[]> {
  const attempts = calendarUrls.map(async (base): Promise<OtsSubmitResult | null> => {
    const res = await withTimeout(
      (signal) => fetchFn(`${base}/digest`, { method: 'POST', body: digest as unknown as BodyInit, signal }),
      SUBMIT_TIMEOUT_MS
    );
    if (!res || !res.ok) return null;
    const buf = new Uint8Array(await res.arrayBuffer());
    // Wire body is a bare Timestamp (no MAGIC header) whose initial msg is
    // the digest; wrap it into a DetachedTimestampFile. Null when it does not
    // parse or commits to a different digest.
    const detached = ensureDetachedReceipt(digest, buf);
    if (!detached) return null;
    return { calendar: base, receipt: detached };
  });
  const settled = await Promise.all(attempts);
  return settled.filter((r): r is OtsSubmitResult => r !== null);
}

/**
 * Asks a calendar for the upgraded (Bitcoin-attested) continuation of a
 * timestamp it accepted. The endpoint is keyed by the commitment the pending
 * attestation sits on (attestation.msgHex, the msg after walking the stored
 * receipt's op chain), not the submitted digest; a digest-keyed GET answers
 * "Not found". Returns the bare Timestamp continuation, or null while pending
 * (plain-text body) or on error. Caller splices and re-validates via
 * mergeUpgradedTimestamp.
 */
export async function fetchUpgradedReceipt(
  commitmentHex: string,
  calendarBase: string,
  fetchFn: FetchFn = fetch
): Promise<Uint8Array | null> {
  const res = await withTimeout((signal) => fetchFn(`${calendarBase}/timestamp/${commitmentHex}`, { signal }), UPGRADE_TIMEOUT_MS);
  if (!res || !res.ok) return null;
  const buf = new Uint8Array(await res.arrayBuffer());
  // Shape check: a binary timestamp continuation starts with an op or an
  // attestation marker; the pending text body does not.
  if (buf.length === 0 || (buf[0] !== 0x00 && buf[0] !== 0x08 && buf[0] !== 0xf0 && buf[0] !== 0xf1 && buf[0] !== 0xff)) return null;
  return buf;
}

// ---------------------------------------------------------------------------
// Bitcoin block headers: fetched, then checked rather than believed.
// ---------------------------------------------------------------------------

/**
 * Esplora-compatible APIs asked for a block header. Two independent
 * operators: the height→hash answer must agree between them before a header
 * is used, so one dishonest or broken server can only make the binding read
 * "unchecked", never "verified". Each request carries the block height,
 * which is roughly the capture day, so callers fetch only on a user's tap
 * (docs/NETWORK.md row 6).
 */
export const DEFAULT_ESPLORA_BASES: readonly string[] = [
  'https://mempool.space/api',
  'https://blockstream.info/api',
];

/** Heights past this are not a Bitcoin block (absurdity ceiling, as beacon.isValidTip). */
const MAX_HEIGHT = 100_000_000;

/**
 * Bitcoin's block hash as explorers print it: SHA-256d of the 80-byte
 * header, byte-reversed. The digest is little-endian on the wire and the
 * display convention reverses it, which is why the comparison against an
 * explorer's hash string must reverse first.
 */
export function blockHashHex(header: Uint8Array): string {
  const h = sha256(sha256(header));
  const rev = new Uint8Array(32);
  for (let i = 0; i < 32; i++) rev[i] = h[31 - i];
  return bytesToHex(rev);
}

/**
 * The compact `bits` field (header bytes 72..76, little-endian) expanded to
 * the 256-bit target. Null for the encodings consensus treats as invalid:
 * the sign bit set, or a zero mantissa.
 */
export function targetFromBits(bits: number): bigint | null {
  const exp = bits >>> 24;
  const mant = bits & 0x007fffff;
  if (bits & 0x00800000) return null;
  if (mant === 0) return null;
  return exp <= 3 ? BigInt(mant) >> BigInt(8 * (3 - exp)) : BigInt(mant) << BigInt(8 * (exp - 3));
}

/** The difficulty-1 target (bits 0x1d00ffff), the easiest mainnet ever allowed. */
export const MAX_TARGET = 0xffffn << 208n;

/**
 * Conservative difficulty floors by height. Real mainnet difficulty at each
 * threshold was well above these (≈1.6e11 at 400,000 in Feb 2016; ≈1.9e12
 * at 500,000 in Dec 2017; ≈1.3e13 at 600,000 in Oct 2019, and ≈1.4e13 at
 * its lowest after the mid-2021 hashrate drop; ≈5.4e13 at 800,000 in Jul
 * 2023), and each floor sits 5–20x under the lowest real value since. The
 * floor makes one forged header cost real mining (≈4e22 hashes at 1e13)
 * instead of a laptop's afternoon at difficulty 1. Below 400,000 the floor
 * is difficulty 1, which still demands valid proof of work; neither the
 * OpenTimestamps anchors (2016 on) nor beacons (this app, 2026 on) live there.
 */
const DIFFICULTY_FLOORS: ReadonlyArray<readonly [number, bigint]> = [
  [800_000, 10_000_000_000_000n],
  [600_000, 1_000_000_000_000n],
  [500_000, 100_000_000_000n],
  [400_000, 10_000_000_000n],
];

/** Smallest difficulty a real mainnet block at `height` can carry, per the floors above. */
export function minDifficultyAt(height: number): bigint {
  for (const [h, d] of DIFFICULTY_FLOORS) if (height >= h) return d;
  return 1n;
}

/** Largest target (easiest work) a real mainnet block at `height` can carry. */
export function maxTargetAt(height: number): bigint {
  return MAX_TARGET / minDifficultyAt(height);
}

/**
 * Whether a displayed block hash carries at least the floor's proof of work
 * for `height`. Offline: a real block hash at that height always passes, and
 * an invented hash fails with overwhelming probability. It cannot show the
 * hash belongs to THAT height (a real hash from another block passes), so a
 * pass is "plausible", never "checked".
 */
export function blockHashMeetsFloor(hashHex: string, height: number): boolean {
  if (!/^[0-9a-f]{64}$/.test(hashHex)) return false;
  if (!Number.isInteger(height) || height < 0 || height >= MAX_HEIGHT) return false;
  return BigInt('0x' + hashHex) <= maxTargetAt(height);
}

export type HeaderCheck = { ok: true; hashHex: string } | { ok: false; reason: string };

/**
 * Checks an 80-byte header against the hash the explorers named for
 * `height`: SHA-256d(header) equals that hash, the hash meets the target its
 * own `bits` declares, and that target is no easier than the height's floor.
 * Pure; no network.
 */
export function verifyBlockHeader(header: Uint8Array, expectedHashHex: string, height: number): HeaderCheck {
  if (header.length !== 80) return { ok: false, reason: 'block header must be exactly 80 bytes' };
  const hashHex = blockHashHex(header);
  if (hashHex !== expectedHashHex.toLowerCase()) {
    return { ok: false, reason: 'header does not hash to the block hash the explorers named' };
  }
  const bits = header[72] | (header[73] << 8) | (header[74] << 16) | (header[75] << 24);
  const target = targetFromBits(bits >>> 0);
  if (target === null || target > MAX_TARGET) return { ok: false, reason: 'header declares an impossible difficulty target' };
  if (target > maxTargetAt(height)) {
    return { ok: false, reason: `header difficulty is below any real block's at height ${height}` };
  }
  if (BigInt('0x' + hashHex) > target) return { ok: false, reason: 'header hash does not meet its own proof-of-work target' };
  return { ok: true, hashHex };
}

export type VerifiedHeaderResult =
  | { ok: true; height: number; header: Uint8Array; hashHex: string; sources: number }
  /** unreachable: a source did not answer · disagree: sources named different hashes · invalid: the header failed a check. */
  | { ok: false; height: number; reason: 'unreachable' | 'disagree' | 'invalid' };

async function fetchText(url: string, fetchFn: FetchFn): Promise<string | null> {
  const res = await withTimeout((signal) => fetchFn(url, { signal }), UPGRADE_TIMEOUT_MS);
  if (!res || !res.ok) return null;
  try {
    return (await res.text()).trim();
  } catch {
    return null;
  }
}

/**
 * Fetches the block header at `height` and returns it only when every
 * source names the same block hash and the header passes verifyBlockHeader.
 * A single configured source (a newsroom's own node) is honored, with the
 * same hash and proof-of-work checks. Never throws.
 */
export async function fetchVerifiedBlockHeader(
  height: number,
  esploraBases: string | readonly string[] = DEFAULT_ESPLORA_BASES,
  fetchFn: FetchFn = fetch
): Promise<VerifiedHeaderResult> {
  if (!Number.isInteger(height) || height < 0 || height >= MAX_HEIGHT) return { ok: false, height, reason: 'invalid' };
  const bases = [...new Set((typeof esploraBases === 'string' ? [esploraBases] : [...esploraBases]).map((b) => b.replace(/\/+$/, '')))];
  if (bases.length === 0) return { ok: false, height, reason: 'unreachable' };
  const answers = await Promise.all(bases.map((b) => fetchText(`${b}/block-height/${height}`, fetchFn).catch(() => null)));
  if (answers.some((a) => a === null)) return { ok: false, height, reason: 'unreachable' };
  const hashes = answers.map((a) => a!.toLowerCase());
  if (!/^[0-9a-f]{64}$/.test(hashes[0])) return { ok: false, height, reason: 'invalid' };
  if (hashes.some((h) => h !== hashes[0])) return { ok: false, height, reason: 'disagree' };
  const hash = hashes[0];
  // Any source may serve the header bytes: once the hash is agreed, the
  // header is self-verifying, so a wrong one is refused, not believed.
  let sawInvalid = false;
  for (const b of bases) {
    const hex = await fetchText(`${b}/block/${hash}/header`, fetchFn).catch(() => null);
    if (hex === null) continue;
    if (!/^[0-9a-fA-F]{160}$/.test(hex)) { sawInvalid = true; continue; }
    const header = hexToBytes(hex.toLowerCase());
    const v = verifyBlockHeader(header, hash, height);
    if (v.ok) return { ok: true, height, header, hashHex: v.hashHex, sources: bases.length };
    sawInvalid = true;
  }
  return { ok: false, height, reason: sawInvalid ? 'invalid' : 'unreachable' };
}

/**
 * The verified 80-byte header at `height`, or null when it could not be
 * fetched or failed a check (see fetchVerifiedBlockHeader). Kept for
 * callers that only need the bytes; the block-binding check in
 * ots.verifyOtsReceipt then reads its Merkle root.
 */
export async function fetchBlockHeader(
  height: number,
  esploraBases: string | readonly string[] = DEFAULT_ESPLORA_BASES,
  fetchFn: FetchFn = fetch
): Promise<Uint8Array | null> {
  const r = await fetchVerifiedBlockHeader(height, esploraBases, fetchFn);
  return r.ok ? r.header : null;
}
