// Source Kit 0.1.0 — bitcoin beacon: a signed time lower bound
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Bitcoin beacon: a signed time lower bound. The hash of the latest known
 * block, embedded in the signed payload, proves the signature was made after
 * that block was mined. With the OpenTimestamps anchor bounding from above:
 *
 *   beacon block time  ≤  signing time  ≤  OTS confirmation time
 *
 * It proves nothing finer; `observedAt` is the device's own clock reading.
 *
 * Refresh is a jittered schedule (app foreground + timer), not a per-capture
 * fetch, so network activity cannot be correlated with a shutter event. It
 * records the block one below the tip (see refreshBeacon). One cached
 * block serves every capture until the next refresh; seal time reads
 * whatever is cached, fresh or stale, and the record carries `observedAt` and
 * `source`. setBeaconEndpoint pins a newsroom's own Esplora instance. With no
 * cached tip the beacon is omitted from the record and capture continues.
 *
 * A beacon is a CLAIM until checked: the signature proves the record names
 * this hash, not that the hash is block N's. beaconState below is the only
 * place that turns it into a met check, and it needs a header verified by
 * otsClient.fetchVerifiedBlockHeader (a user's tap; see docs/NETWORK.md).
 */

import { blockHashMeetsFloor } from './otsClient';

export interface BeaconCommitment {
  chain: 'bitcoin';
  /** 64 lowercase hex chars — the block hash observed. */
  blockHash: string;
  /** Block height, monotonicity-checked against the cache. */
  blockHeight: number;
  /** When the device fetched this tip (ISO), from the self-reported device clock. */
  observedAt: string;
  /** Host that served the tip (e.g. "mempool.space"). Self-reported. */
  source: string;
  /** Disclosure label carried in the record, as with captureIntegrity/deviceIntegrity. */
  note: 'lower-bound: signing happened after this block existed; observation time self-reported';
}

export const BEACON_NOTE: BeaconCommitment['note'] =
  'lower-bound: signing happened after this block existed; observation time self-reported';

/** Default tip endpoints (Esplora-compatible). Override with setBeaconEndpoint. */
export const DEFAULT_BEACON_ENDPOINTS = [
  'https://mempool.space',
  'https://blockstream.info',
] as const;

/** Base refresh cadence; actual delay adds uniform jitter — see nextRefreshDelayMs. */
export const BEACON_REFRESH_BASE_MS = 10 * 60 * 1000; // 10 min
export const BEACON_REFRESH_JITTER_MS = 5 * 60 * 1000; // +0–5 min

/** A cached tip older than this is reported as stale by the verifier copy. */
export const BEACON_STALE_MS = 60 * 60 * 1000; // 1 hour

interface Cache {
  blockHash: string;
  blockHeight: number;
  observedAtMs: number;
  source: string;
}

let cache: Cache | null = null;
let pinnedEndpoint: string | null = null;

/** Deterministic-shape check for a tip response. Exported for the verifier. */
export function isValidTip(blockHash: unknown, blockHeight: unknown): boolean {
  return (
    typeof blockHash === 'string' &&
    /^[0-9a-f]{64}$/.test(blockHash) &&
    typeof blockHeight === 'number' &&
    Number.isInteger(blockHeight) &&
    blockHeight >= 0 &&
    blockHeight < 100_000_000 // absurdity ceiling, not a consensus rule
  );
}

/**
 * Jittered delay until the next scheduled refresh; `rng` is injectable for
 * tests. The jitter keeps fetches off a correlatable rhythm.
 */
export function nextRefreshDelayMs(rng: () => number = Math.random): number {
  return BEACON_REFRESH_BASE_MS + Math.floor(rng() * BEACON_REFRESH_JITTER_MS);
}

/** Pin a user/newsroom endpoint (Esplora base URL). null restores defaults. */
export function setBeaconEndpoint(baseUrl: string | null): void {
  pinnedEndpoint = baseUrl ? baseUrl.replace(/\/+$/, '') : null;
}

export function beaconEndpoints(): string[] {
  return pinnedEndpoint ? [pinnedEndpoint] : [...DEFAULT_BEACON_ENDPOINTS];
}

/** Whatever is cached right now — fresh or stale. Null when never fetched. */
export function currentBeacon(nowMs: number = Date.now()): BeaconCommitment | null {
  if (!cache) return null;
  return {
    chain: 'bitcoin',
    blockHash: cache.blockHash,
    blockHeight: cache.blockHeight,
    observedAt: new Date(cache.observedAtMs).toISOString(),
    source: cache.source,
    note: BEACON_NOTE,
  };
}

/** Test hook: reset module state. */
export function resetBeaconForTests(): void {
  cache = null;
  pinnedEndpoint = null;
}

/**
 * Fetches the tip height, then the hash of the block one below it, and
 * updates the cache, trying each endpoint in order. The hash is asked for by
 * height, so hash and height come from one answer (two parallel tip requests
 * could straddle a new block and pair one block's hash with the next one's
 * height). One confirmation back from the tip: a one-block reorganization,
 * which happens a few times a year, would otherwise leave records naming a
 * block the chain dropped, and beaconState would read them as contradicted.
 * A response that fails shape validation or regresses in height is refused,
 * so a hostile or broken endpoint cannot move the lower bound backwards.
 * Never throws; returns null when every endpoint fails.
 */
export async function refreshBeacon(
  fetchImpl: typeof fetch = fetch,
  nowMs: number = Date.now()
): Promise<BeaconCommitment | null> {
  for (const base of beaconEndpoints()) {
    try {
      const heightRes = await fetchImpl(`${base}/api/blocks/tip/height`);
      if (!heightRes.ok) continue;
      const tipText = (await heightRes.text()).trim();
      if (!/^\d{1,9}$/.test(tipText)) continue;
      const blockHeight = Number(tipText) - 1;
      if (!Number.isInteger(blockHeight) || blockHeight < 0) continue;
      if (cache && blockHeight < cache.blockHeight) continue; // refuse regression
      const hashRes = await fetchImpl(`${base}/api/block-height/${blockHeight}`);
      if (!hashRes.ok) continue;
      const blockHash = (await hashRes.text()).trim().toLowerCase();
      if (!isValidTip(blockHash, blockHeight)) continue;
      const source = base.replace(/^https?:\/\//, '');
      cache = { blockHash, blockHeight, observedAtMs: nowMs, source };
      return currentBeacon(nowMs);
    } catch {
      // Endpoint failed; try the next one.
    }
  }
  return null;
}

/**
 * What a reader may say about a record's beacon.
 *   checked       the hash equals the verified header hash at that height,
 *                 and the block precedes any verified anchor block. Only
 *                 this state may render as a met "Sealed after block N".
 *   claimed       plausible, not checked (offline, or the height was not
 *                 fetched). Render as the record's claim, not as met.
 *   contradicted  cannot be block N on the chain as it stands: malformed,
 *                 lacking the proof of work any real block at that height
 *                 carries, a different hash than the verified header's, or
 *                 at/after the block that anchors the payload containing
 *                 it. One honest cause exists: the device cached a tip that
 *                 a one-block reorganization later replaced (it happens a
 *                 few times a year). So the wording a reader sees states
 *                 the fact ("the chain has a different block there"), not
 *                 an accusation.
 */
export type BeaconCheck = 'checked' | 'claimed' | 'contradicted';

/**
 * Judges a beacon against what this device verified.
 *
 * `verifiedHashes` maps height → display hash (lowercase hex) and must hold
 * only hashes from otsClient.fetchVerifiedBlockHeader. `verifiedAnchorHeight`
 * is the OpenTimestamps block height ONLY when the receipt's block binding
 * verified against such a header; pass null otherwise. The receipt sits
 * outside the signature, so an unverified one could be attached by anyone
 * to make a genuine beacon read as contradicted.
 *
 * The ordering is strict: the anchoring transaction commits to a payload
 * that contains the beacon hash, so it cannot sit in the beacon block
 * itself (that block's hash covers its own transactions).
 */
export function beaconState(
  beacon: { blockHash: unknown; blockHeight: unknown } | null | undefined,
  verifiedHashes?: Readonly<Record<number, string>> | null,
  verifiedAnchorHeight?: number | null,
): BeaconCheck | null {
  if (!beacon) return null;
  if (!isValidTip(beacon.blockHash, beacon.blockHeight)) return 'contradicted';
  const hash = beacon.blockHash as string;
  const height = beacon.blockHeight as number;
  if (!blockHashMeetsFloor(hash, height)) return 'contradicted';
  if (typeof verifiedAnchorHeight === 'number' && height >= verifiedAnchorHeight) return 'contradicted';
  const known = verifiedHashes?.[height];
  if (typeof known === 'string') return known.toLowerCase() === hash ? 'checked' : 'contradicted';
  return 'claimed';
}

