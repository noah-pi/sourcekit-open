// Source Kit 0.1.0 — escalating lockout for the 6-digit vault PIN
// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * Escalating lockout for the 6-digit vault PIN (hashing lives in passcode.ts).
 * The first 4 failures are free; from the 5th each failure locks the keypad,
 * doubling from 30 s to a 5-minute ceiling:
 *   5th → 30 s, 6th → 60 s, 7th → 2 min, 8th → 4 min, 9th+ → 5 min.
 * A successful unlock resets the counter. Attempts and the lock persist in
 * SecureStore, so force-quitting does not clear a lockout.
 *
 * Timing is src/vault/lockoutPolicy.ts: with the vault-files native module the
 * lock runs on CLOCK_MONOTONIC, so moving the system clock neither ends it
 * early nor stretches it; a reboot restarts the window. Without the module
 * (Expo Go, an older build) it falls back to the wall clock, clamped so a
 * clock moved back cannot lengthen it; moving the clock forward still ends it
 * early on that path.
 */
import * as SecureStore from 'expo-secure-store';
import {
  FREE_FAILURES,
  parseStoredLockout,
  remainingLockMs,
  stateAfterFailure,
  type StoredLockout,
} from '../vault/lockoutPolicy';
import { monotonicMs } from '../vault/vaultNative';

const KEY = 'vault_pin_lockout_v1';
// This device only, unlocked only — same keychain class as passcode.ts, so the
// counter never migrates to another device in a backup.
const OPTIONS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

export { FREE_FAILURES };

/** attempts, and the lock's remaining time measured when this was read. */
export type LockoutState = { attempts: number; remainingMs: number };

async function readStored(): Promise<StoredLockout> {
  try {
    return parseStoredLockout(await SecureStore.getItemAsync(KEY, OPTIONS));
  } catch {
    return parseStoredLockout(null);
  }
}

async function save(s: StoredLockout): Promise<void> {
  try {
    await SecureStore.setItemAsync(KEY, JSON.stringify(s), OPTIONS);
  } catch {}
}

export async function getLockoutState(): Promise<LockoutState> {
  const s = await readStored();
  const { remainingMs, rebased } = remainingLockMs(s, Date.now(), monotonicMs());
  if (rebased) await save(rebased);
  return { attempts: s.attempts, remainingMs };
}

export type FailureResult = { attempts: number; lockedForMs: number };

/** Record a failed attempt; returns how long the keypad is now locked (0 if not). */
export async function recordFailure(): Promise<FailureResult> {
  const next = stateAfterFailure(await readStored(), Date.now(), monotonicMs());
  await save(next);
  return { attempts: next.attempts, lockedForMs: next.lockMs ?? 0 };
}

/** Successful unlock — clear the counter. */
export async function resetLockout(): Promise<void> {
  await save({ attempts: 0, untilMs: 0 });
}

/**
 * In-session countdown deadline on the JS monotonic clock (performance.now),
 * which a change to the system clock does not move.
 */
export function lockDeadlineFromNow(ms: number): number {
  return performance.now() + ms;
}

/** Remaining lockout in whole seconds against a lockDeadlineFromNow deadline (0 when not locked). */
export function lockedSecondsRemaining(deadline: number): number {
  return Math.max(0, Math.ceil((deadline - performance.now()) / 1000));
}
