// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Bridge to the vault's native module (modules/vault-files). Every function
 * degrades when the module is absent (Expo Go, a build made before the module
 * existed, web): callers get null/false and keep their JS fallback, and
 * nothing here throws on a missing module.
 */

import { Platform } from 'react-native';
import { requireOptionalNativeModule } from 'expo-modules-core';

interface VaultFilesNative {
  setExcludedFromBackup(path: string, excluded: boolean): Promise<boolean>;
  isExcludedFromBackup(path: string): Promise<boolean>;
  renameReplacing(from: string, to: string): Promise<void>;
  monotonicMs(): number;
}

let native: VaultFilesNative | null = null;
try {
  if (Platform.OS === 'ios') native = requireOptionalNativeModule<VaultFilesNative>('VaultFiles');
} catch {
  native = null;
}

export function vaultNativeAvailable(): boolean {
  return native !== null;
}

/**
 * Marks a folder (and so everything in it) excluded from iCloud and computer
 * backups. Returns the value read back: true only when the OS confirms the
 * exclusion, false when the module is absent or the call failed.
 */
export async function excludeFromBackup(path: string): Promise<boolean> {
  if (!native) return false;
  try {
    return (await native.setExcludedFromBackup(path, true)) === true;
  } catch {
    return false;
  }
}

/** Atomic replace through rename(2); null when the module is absent. Throws when the rename fails. */
export async function renameReplacing(from: string, to: string): Promise<true | null> {
  if (!native) return null;
  await native.renameReplacing(from, to);
  return true;
}

/** CLOCK_MONOTONIC in ms, or null without the native module. */
export function monotonicMs(): number | null {
  if (!native) return null;
  try {
    const v = native.monotonicMs();
    return typeof v === 'number' && Number.isFinite(v) ? v : null;
  } catch {
    return null;
  }
}
