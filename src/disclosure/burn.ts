// Source Kit 0.1.0 — burn scheduler and per-item disclosure store
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Burn scheduler and per-item disclosure store.
 *
 * Each sealed item carries a DisclosureItemState: committed claims, the
 * sealed-profile bundle, the root, and, until a burn, the master seed.
 * `burnAfterHours` is per item and defaults to never. A burn destroys the
 * master seed, so withheld rungs can no longer be disclosed. Claim values
 * still live in the vault store; what burn destroys is the proof material
 * for withheld rungs. The UI wording is BURN_FINALITY_WORDING below.
 *
 * Erasure is cryptographic only through the store: in the app the seed is
 * sealed under a per-item keychain key and a burn deletes that key, so old
 * copies of the file stop opening (src/vault/disclosureStore.ts). This
 * module's applyBurn only drops the field from the in-memory record; a store
 * that merely rewrote the file would leave every earlier ciphertext of the
 * seed readable under the vault key. The wording follows what the store did:
 * burnFinalityWording() says "deletes the key" only for a state the store
 * marked (seedCustody before, burnErasure after), and the weaker sentence
 * otherwise.
 *
 * Invariants:
 *   - Every burn appends a `burn` event to the item's event log.
 *   - Salts derive from the seed at openSubset time only; this module
 *     never holds a salt table.
 *   - Bundles already exported keep verifying after a burn.
 *   - The scheduler is policy plus an injected store: the app runs it on
 *     foreground (from sealQueue.resumeSealQueue) against a vault-sealed
 *     file store, the lab against memory.
 *
 * Exporting a non-Sealed profile returns verifyBundle's residual list
 * alongside the bundle for the UI to render.
 */

import { commitContext } from './commit';
import {
  openSubset,
  profileSelection,
  verifyBundle,
  type DisclosureBundle,
  type DisclosureProfile,
} from './bundle';
import type { CommittedInventoryAssertion } from './commit';
import type { ContextClaim } from './inventory';

/**
 * The honesty sentence the UI shows before and after a burn, for an item whose
 * seed is sealed under its own keychain key (the crypto-shredding store). The
 * backup sentence is there because an encrypted backup restored onto the same
 * phone can bring back keychain items and, for files backed up before they
 * were excluded from backups, the seed file too.
 */
export const BURN_FINALITY_WORDING =
  'Locking deletes this exhibit’s disclosure key from this phone, so withheld details can no longer be proven to anyone. ' +
  'The details themselves stay readable in your vault, and anything already shared stays as it is. ' +
  'Restoring a backup made before the lock onto this same phone could undo it.';

/**
 * The same sentence for a seed the store did not seal under an item key (a
 * file from before per-item keys, or a store without them): the lock only
 * drops the seed from the current file, and older copies still hold it.
 */
export const BURN_FINALITY_WORDING_LEGACY =
  'Locking removes the master seed from this exhibit’s current file, so withheld details can no longer be proven from it. ' +
  'Older copies of that file, such as one in a backup made before the lock, still hold the seed under this phone’s vault key. ' +
  'The details themselves stay readable in your vault, and anything already shared stays as it is.';

/**
 * Appended for an item whose seed was once stored under the vault key (a
 * file from before per-item keys, migrated): copies of that older file are
 * outside what deleting the item key can reach.
 */
export const BURN_FINALITY_MIGRATED_NOTE =
  'Copies of this exhibit’s file from before per-exhibit keys, such as one in an older backup, still hold the seed under this phone’s vault key.';

/** Shown when the item key is gone without a recorded lock (DisclosureItemState.seedLost). */
export const SEED_LOST_WORDING =
  'This exhibit’s disclosure key is missing from this phone’s keychain, and no lock was recorded. ' +
  'Withheld details can no longer be proven. The details themselves stay readable in your vault.';

/** Which finality sentence is true of this item, before or after its burn. */
export function burnFinalityWording(state: DisclosureItemState): string {
  if (state.seedLost) return SEED_LOST_WORDING;
  const keyed = state.masterSeedHex === undefined ? state.burnErasure === 'item-key-deleted' : state.seedCustody === 'item-key';
  if (!keyed) return BURN_FINALITY_WORDING_LEGACY;
  return state.seedFormerlyUnderVaultKey ? `${BURN_FINALITY_WORDING} ${BURN_FINALITY_MIGRATED_NOTE}` : BURN_FINALITY_WORDING;
}

export interface DisclosureEvent {
  type: 'commit' | 'open' | 'burn';
  at: string;
  /** Present on 'open' events: which profile was derived. */
  profile?: DisclosureProfile;
}

export interface DisclosureItemState {
  itemId: string;
  createdAt: string;
  /** Merkle root committed in the manifest's com.verify.contextTree assertion. */
  root: string;
  /** The committed claims, values included; sealed at rest by the store. */
  claims: ContextClaim[];
  inventoryAssertion: CommittedInventoryAssertion;
  /** The default Sealed-profile bundle produced at commit. */
  sealedBundle: DisclosureBundle;
  /**
   * Hex master seed: present until a burn, deleted after. The only way a
   * withheld rung can be opened (salts derive from it and exist
   * nowhere else).
   */
  masterSeedHex?: string;
  /** Burn policy: destroy the seed this many hours after createdAt. Absent = never. */
  burnAfterHours?: number;
  /** Set by applyBurn; the seed is gone from this moment on. */
  burnedAt?: string;
  /**
   * Set when a scheduled burn attempt failed (e.g. the store's save threw).
   * Cleared by the next successful burn. A failing store can also defeat
   * this recording; the scheduler isolates the failure to the one item.
   */
  burnFailure?: { at: string; error: string };
  /**
   * Set by the store on load when the item's per-item key is missing from the
   * keychain without a recorded burn (a keychain reset, a restore onto another
   * device). The seed cannot be recovered, so the state carries no
   * masterSeedHex, but this is not a burn and is not reported as one.
   */
  seedLost?: { detectedAt: string };
  /**
   * Load-time annotation, never persisted: the store holds this item's seed
   * under its own keychain key, so a burn will delete a key.
   */
  seedCustody?: 'item-key';
  /** Persisted by the store when a burn deleted the item key and confirmed it gone. */
  burnErasure?: 'item-key-deleted';
  /** Persisted by the store when it migrated a seed that had been stored under the vault key. */
  seedFormerlyUnderVaultKey?: true;
  /** Action log: commit, open, and burn events. */
  events: DisclosureEvent[];
}

export interface CommittedCaptureForStore {
  root: string;
  claims: ContextClaim[];
  inventoryAssertion: CommittedInventoryAssertion;
  sealedBundle: DisclosureBundle;
  masterSeedHex: string;
}

/** Build the stored state for a freshly sealed item (commit event recorded). */
export function createItemState(
  itemId: string,
  capture: CommittedCaptureForStore,
  opts?: { burnAfterHours?: number; now?: Date }
): DisclosureItemState {
  const at = (opts?.now ?? new Date()).toISOString();
  const state: DisclosureItemState = {
    itemId,
    createdAt: at,
    root: capture.root,
    claims: capture.claims,
    inventoryAssertion: capture.inventoryAssertion,
    sealedBundle: capture.sealedBundle,
    masterSeedHex: capture.masterSeedHex,
    events: [{ type: 'commit', at }],
  };
  if (opts?.burnAfterHours !== undefined) state.burnAfterHours = opts.burnAfterHours;
  return state;
}

/** Is this item's seed due for destruction at `now`? Default policy: never. */
export function shouldBurn(state: DisclosureItemState, now: Date): boolean {
  if (state.burnedAt !== undefined || state.masterSeedHex === undefined) return false;
  if (state.burnAfterHours === undefined) return false; // default: never
  const dueMs = Date.parse(state.createdAt) + state.burnAfterHours * 3600_000;
  return now.getTime() >= dueMs;
}

/**
 * Destroy the master seed: the field is set to undefined and the property
 * deleted from the record. JS strings are immutable, so transient copies
 * cannot be scrubbed; the guarantee is that the seed is never persisted
 * again and no salt table exists. A second call throws rather than
 * re-recording a burn.
 */
export function applyBurn(state: DisclosureItemState, now: Date): DisclosureItemState {
  if (state.masterSeedHex === undefined) {
    throw new Error(`burn: item '${state.itemId}' is already burned (${state.burnedAt ?? 'time unknown'}): ${BURN_FINALITY_WORDING}`);
  }
  const at = now.toISOString();
  const next: DisclosureItemState = {
    ...state,
    // Clear-then-delete so the stored record never carries the seed again.
    // A successful burn also clears any earlier recorded burn failure.
    masterSeedHex: undefined,
    burnFailure: undefined,
    burnedAt: at,
    events: [...state.events, { type: 'burn', at }],
  };
  delete next.masterSeedHex;
  delete next.burnFailure;
  return next;
}

/** Error thrown when opening a burned item; the 'burned:' prefix is pinned, the rest follows what happened. */
export function burnedOpenError(state: DisclosureItemState): Error {
  if (state.seedLost) {
    return new Error(`not locked, but unavailable: ${SEED_LOST_WORDING} (item '${state.itemId}')`);
  }
  const what =
    state.burnErasure === 'item-key-deleted'
      ? 'the disclosure key was deleted, so the master seed can no longer be decrypted.'
      : 'the master seed was removed from this exhibit’s file.';
  return new Error(
    `burned: ${what} ${burnFinalityWording(state)} (item '${state.itemId}', burned at ${state.burnedAt ?? 'unknown time'})`
  );
}

function hexToSeed(hex: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error('burn: stored master seed is malformed');
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Rebuild the commitment (tree included) from the stored claims and seed.
 * commitContext is deterministic, so the rebuilt root must equal the stored
 * root; a mismatch means the stored state was altered and throws.
 */
function rebuildCommitment(state: DisclosureItemState, seed: Uint8Array) {
  const committed = commitContext(seed, state.claims, state.inventoryAssertion.neverRecorded);
  if (committed.root !== state.root) {
    throw new Error(
      `burn: stored state for '${state.itemId}' does not recompute to its committed root ` +
      `(${committed.root} ≠ ${state.root}); the vault record was altered after commit`
    );
  }
  return committed;
}

/**
 * Derive a bundle for `profile` on demand from the master seed; without the
 * seed it is impossible for anyone, so after a burn this throws the 'burned'
 * error. An 'open' event is recorded on the returned state for the caller to
 * persist.
 */
export function openForItem(
  state: DisclosureItemState,
  profile: DisclosureProfile,
  customClaimIds?: string[],
  now: Date = new Date()
): { bundle: DisclosureBundle; state: DisclosureItemState } {
  if (state.masterSeedHex === undefined) throw burnedOpenError(state);
  const seed = hexToSeed(state.masterSeedHex);
  const committed = rebuildCommitment(state, seed);
  const bundle = openSubset(
    committed.tree,
    committed.leaves,
    seed,
    profileSelection(profile, customClaimIds),
    profile,
    state.inventoryAssertion.neverRecorded,
    state.inventoryAssertion.entries,
    profile === 'custom' ? customClaimIds : undefined
  );
  return {
    bundle,
    state: { ...state, events: [...state.events, { type: 'open', at: now.toISOString(), profile }] },
  };
}

/**
 * Disclosure export path: derives the requested profile's bundle and verifies
 * it against the stored root and inventory. `residuals` is verifyBundle's
 * named failures (profile mismatch, accounting gaps), empty when clean.
 */
export function exportForItem(
  state: DisclosureItemState,
  profile: DisclosureProfile,
  customClaimIds?: string[],
  now: Date = new Date()
): { bundle: DisclosureBundle; residuals: string[]; state: DisclosureItemState } {
  const opened = openForItem(state, profile, customClaimIds, now);
  const residuals = verifyBundle(opened.bundle, state.root, state.inventoryAssertion).failures;
  return { bundle: opened.bundle, residuals, state: opened.state };
}

// ---------------------------------------------------------------------------
// Persistence and scheduler. The store is injected: vault-sealed files in the
// app, memory in the lab. Policy is identical either way.
// ---------------------------------------------------------------------------

export interface DisclosureStore {
  listIds(): Promise<string[]>;
  load(itemId: string): Promise<DisclosureItemState | null>;
  /**
   * Persist a state. For a burned state (no masterSeedHex) the app store
   * destroys the item key and throws if it cannot confirm that, so a throw
   * here means "not burned" and the scheduler records burnFailure.
   */
  save(state: DisclosureItemState): Promise<void>;
  /**
   * Optional one-time upgrade of older stored states (v1: seed under the
   * shared vault key) to the per-item-key format, run before any burn so a
   * due burn destroys a key rather than overwriting a file.
   */
  migrate?(): Promise<unknown>;
}

/**
 * Run due burns. Every burned item is saved with its burn event. Returns the
 * ids burned this run; an empty run is the normal case.
 *
 * Per-item containment: a failing load/save for one item never aborts later
 * items. The failure is recorded in that item's own `burnFailure` on a
 * best-effort basis, since a broken store can also fail that write.
 */
export async function runBurnScheduler(store: DisclosureStore, now: Date = new Date()): Promise<string[]> {
  const burned: string[] = [];
  if (store.migrate) {
    try {
      await store.migrate();
    } catch {
      // Per-item migration failures are contained in the store; a burn of an
      // unmigrated item still destroys the seed field, without the key step.
    }
  }
  for (const id of await store.listIds()) {
    try {
      const state = await store.load(id);
      if (!state || !shouldBurn(state, now)) continue;
      await store.save(applyBurn(state, now));
      burned.push(id);
    } catch (err) {
      try {
        const state = await store.load(id);
        if (state && state.masterSeedHex !== undefined) {
          await store.save({
            ...state,
            burnFailure: { at: now.toISOString(), error: err instanceof Error ? err.message : String(err) },
          });
        }
      } catch {
        // The store itself is failing; the next run retries.
      }
    }
  }
  return burned;
}
