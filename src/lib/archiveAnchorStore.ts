// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Archive re-anchoring, app wiring: storage, network, triggers, and the
 * count Settings shows. The hashing, the verifier and the pass logic
 * (createArchiveAnchorer) live in archiveAnchor.ts, free of native imports.
 *
 * A pass (runArchiveAnchorPass) does three things, in order:
 *   1. retries every batch the calendars have not yet confirmed: a batch
 *      that never reached a calendar is submitted again, a pending receipt
 *      is upgraded the same way otsQueue upgrades a record's;
 *   2. builds one new tree over every signed capture not yet in a batch,
 *      plus the App Attest attestation object if no batch holds it, and
 *      submits the tree's anchor digest (only 32 bytes leave the device);
 *   3. saves.
 * Passes run at launch and a jittered few minutes after a capture seals
 * (scheduleArchiveAnchorPass), never inline with the shutter. Nothing runs
 * while "Blockchain timestamping" is off; the count is still reported.
 *
 * Storage. Batches (leaf hashes, root, receipts) are sealed with the vault
 * key (sealVaultJson) into Documents/archive-anchor/batches.sealed. A
 * record's inclusion path is recomputed from its batch's leaves on demand
 * (archiveProofForRecord), which is the same evidence in less space. A file
 * that cannot be read while the vault is locked is left alone; one that
 * cannot be read with a working vault key belongs to an erased vault and is
 * set aside, never overwritten in place.
 *
 * VAULT WIRING STILL NEEDED (owned by the vault code, not this file):
 *   - destroyVault should delete Documents/archive-anchor/ (the file is
 *     unreadable after the key is gone; this module sets it aside, but the
 *     wipe should not leave it).
 *   - export / proof bundles should carry archiveProofForRecord(id) beside
 *     the record, and the App Attest proof beside the attestation, so a
 *     reader can run verifyRecordArchiveAnchor offline.
 *   - the directory should be excluded from iCloud backup like the vault's
 *     own (the file is sealed under a this-device-only key, so a backup
 *     copy is useless); not done here to avoid depending on vault-native
 *     code that is still changing.
 *   - deleteItem needs nothing: a deleted record's leaf stays in its tree
 *     (the root must not change) and is simply never asked for.
 */

import * as FileSystem from 'expo-file-system/legacy';
import { OTS_CALENDARS } from './ots';
import { fetchUpgradedReceipt, submitDigestToCalendars } from './otsClient';
import { readFileBytes, writeFileBytes } from './fileHash';
import { getAttestState } from './appAttest';
import {
  createArchiveAnchorer,
  type ArchiveAnchorCounts,
  type ArchiveAnchorer,
  type ArchiveInclusionProof,
  type StoredArchive,
} from './archiveAnchor';
import { getRecord, listItems, sealVaultJson, unsealVaultJson } from '../vault/vaultFs';
import { excludeFromBackup } from '../vault/vaultNative';
import { useStore } from '../store/useStore';

// ---------------------------------------------------------------------------
// App wiring
// ---------------------------------------------------------------------------

const DIR = `${FileSystem.documentDirectory}archive-anchor/`;
const FILE = `${DIR}batches.sealed`;

let appAnchorer: ArchiveAnchorer | null = null;

async function app(): Promise<ArchiveAnchorer> {
  if (appAnchorer) return appAnchorer;
  appAnchorer = createArchiveAnchorer({
    async load() {
      const info = await FileSystem.getInfoAsync(FILE);
      if (!info.exists) return null;
      const bytes = await readFileBytes(FILE);
      const parsed = await unsealVaultJson<StoredArchive>(bytes);
      if (parsed && parsed.v === 1 && Array.isArray(parsed.batches)) return parsed;
      // Unreadable: locked, or sealed under a key that no longer exists.
      // Probe the key: if sealing works, the file is from an erased vault.
      try {
        await sealVaultJson({ probe: 1 });
      } catch {
        return 'locked';
      }
      await FileSystem.moveAsync({ from: FILE, to: `${DIR}batches.stale-${Date.now()}` }).catch(() => {});
      return null;
    },
    async save(archive) {
      const info = await FileSystem.getInfoAsync(DIR);
      if (!info.exists) {
        await FileSystem.makeDirectoryAsync(DIR, { intermediates: true });
        // Same backup rule as the vault (vaultFs.ensureVaultDirs re-marks it later).
        await excludeFromBackup(DIR).catch(() => false);
      }
      const tmp = `${FILE}.tmp`;
      await writeFileBytes(tmp, await sealVaultJson(archive));
      await FileSystem.moveAsync({ from: tmp, to: FILE });
    },
    async listRecordIds() {
      return (await listItems()).map((i) => i.id);
    },
    getRecord: (id) => getRecord(id),
    async attestation() {
      return (await getAttestState())?.attestationBase64 ?? null;
    },
    submit: (digest) => submitDigestToCalendars(digest, OTS_CALENDARS),
    fetchUpgrade: (commitment, calendar) => fetchUpgradedReceipt(commitment, calendar),
    enabled: () => useStore.getState().settings.otsEnabled,
    now: () => new Date().toISOString(),
  });
  return appAnchorer;
}

/** One pass: retry unconfirmed trees, anchor what is new. Never throws. */
export async function runArchiveAnchorPass(): Promise<void> {
  try {
    await (await app()).runPass();
  } catch {
    // best-effort, retried at the next trigger
  }
}

let scheduled: ReturnType<typeof setTimeout> | null = null;

/**
 * Called after a capture seals. Waits a jittered 3–8 minutes so a burst of
 * captures lands in one tree and the submission does not track the shutter.
 */
export function scheduleArchiveAnchorPass(): void {
  if (scheduled) return;
  const delay = 180_000 + Math.floor(Math.random() * 300_000);
  scheduled = setTimeout(() => {
    scheduled = null;
    void runArchiveAnchorPass();
  }, delay);
}

/** Counts for the Settings line; null while the vault cannot be read. */
export async function archiveAnchorCounts(): Promise<ArchiveAnchorCounts | null> {
  try {
    return await (await app()).counts();
  } catch {
    return null;
  }
}

/** A record's archive anchor proof, for export beside the record. */
export async function archiveProofForRecord(id: string): Promise<ArchiveInclusionProof | null> {
  try {
    return await (await app()).proofForRecord(id);
  } catch {
    return null;
  }
}

/** The App Attest attestation object's archive anchor proof. */
export async function archiveProofForAttestation(attestationBase64: string): Promise<ArchiveInclusionProof | null> {
  try {
    return await (await app()).proofForAttestation(attestationBase64);
  } catch {
    return null;
  }
}
