// Written with AI assistance. Verification: docs/PROVENANCE.md.
/**
 * PIN lockout timing, pure. Storage and clocks are the caller's
 * (src/lib/pinLockout.ts); the node tests drive this file directly.
 *
 * The old lock was `untilMs` on the wall clock alone, so:
 *   - setting the clock forward expired a lockout at once;
 *   - setting it back made `untilMs - now` grow without bound, locking the
 *     owner out for as long as the clock had been moved.
 * Now a lock stores its duration and the time it was set on two clocks:
 *   - the wall clock, which survives reboots but can be moved;
 *   - a monotonic clock (native CLOCK_MONOTONIC: counts through sleep, ignores
 *     clock changes, restarts at reboot), when the native module is present.
 * With a monotonic reading the lock runs on it alone. A monotonic value below
 * the stored one means the phone rebooted: the elapsed time is unknown, so
 * the full duration restarts from now (the caller persists the rebase). That
 * costs a rebooted owner at most one extra window (5 minutes) and removes
 * "reboot, move the clock forward" as a bypass.
 * Without a monotonic clock (Expo Go, tests) the wall clock is used, clamped
 * so a clock moved back can never lock longer than the stored duration. A
 * clock moved forward still expires the lock early on that path; the
 * attempt counter is not reset by expiry, so the next failures still lock
 * at the escalated length.
 */

export const FREE_FAILURES = 4;
export const BASE_LOCK_MS = 30_000;
export const MAX_LOCK_MS = 300_000;

export interface StoredLockout {
  attempts: number;
  /** Wall-clock end of the lock; kept for older readers and the UI countdown. */
  untilMs: number;
  /** Duration of the current lock; absent in records written before this format. */
  lockMs?: number;
  /** Wall clock when the lock was set. */
  setWallMs?: number;
  /** Monotonic clock when the lock was set; null when none was available. */
  setMonoMs?: number | null;
}

export function lockDurationMs(attempts: number): number {
  if (attempts <= FREE_FAILURES) return 0;
  return Math.min(BASE_LOCK_MS * 2 ** (attempts - FREE_FAILURES - 1), MAX_LOCK_MS);
}

export function parseStoredLockout(raw: string | null): StoredLockout {
  if (!raw) return { attempts: 0, untilMs: 0 };
  try {
    const p = JSON.parse(raw) as Partial<StoredLockout>;
    if (typeof p.attempts !== 'number' || typeof p.untilMs !== 'number' || !Number.isFinite(p.attempts)) {
      return { attempts: 0, untilMs: 0 };
    }
    const out: StoredLockout = { attempts: Math.max(0, Math.floor(p.attempts)), untilMs: p.untilMs };
    if (typeof p.lockMs === 'number' && Number.isFinite(p.lockMs)) out.lockMs = Math.min(Math.max(0, p.lockMs), MAX_LOCK_MS);
    if (typeof p.setWallMs === 'number') out.setWallMs = p.setWallMs;
    if (typeof p.setMonoMs === 'number') out.setMonoMs = p.setMonoMs;
    return out;
  } catch {
    return { attempts: 0, untilMs: 0 };
  }
}

export function stateAfterFailure(s: StoredLockout, wallNow: number, monoNow: number | null): StoredLockout {
  const attempts = s.attempts + 1;
  const lockMs = lockDurationMs(attempts);
  if (lockMs === 0) return { attempts, untilMs: 0 };
  return { attempts, untilMs: wallNow + lockMs, lockMs, setWallMs: wallNow, setMonoMs: monoNow };
}

/**
 * Remaining lock time, plus a rebased record when a reboot was detected (the
 * caller must persist it so the restarted window counts down from now).
 */
export function remainingLockMs(
  s: StoredLockout,
  wallNow: number,
  monoNow: number | null,
): { remainingMs: number; rebased: StoredLockout | null } {
  if (s.lockMs === undefined) {
    // Record from before this format: wall clock only, clamped.
    const left = Math.min(Math.max(0, s.untilMs - wallNow), MAX_LOCK_MS);
    return { remainingMs: left, rebased: null };
  }
  const lockMs = s.lockMs;
  if (lockMs <= 0) return { remainingMs: 0, rebased: null };
  if (monoNow !== null && typeof s.setMonoMs === 'number') {
    if (monoNow >= s.setMonoMs) {
      return { remainingMs: Math.max(0, lockMs - (monoNow - s.setMonoMs)), rebased: null };
    }
    // Monotonic went backwards: a reboot. Restart the full window from now.
    return {
      remainingMs: lockMs,
      rebased: { ...s, untilMs: wallNow + lockMs, setWallMs: wallNow, setMonoMs: monoNow },
    };
  }
  if (monoNow !== null && typeof s.setMonoMs !== 'number') {
    // Lock set without a monotonic clock, read with one: adopt it from now.
    // The full window restarts once; afterwards the lock runs on the
    // monotonic clock like any other.
    return {
      remainingMs: lockMs,
      rebased: { ...s, untilMs: wallNow + lockMs, setWallMs: wallNow, setMonoMs: monoNow },
    };
  }
  const setWall = s.setWallMs ?? s.untilMs - lockMs;
  const elapsed = wallNow - setWall;
  // Clock moved back (elapsed < 0): count the whole duration, never more.
  const left = elapsed < 0 ? lockMs : Math.max(0, lockMs - elapsed);
  return { remainingMs: Math.min(left, lockMs), rebased: null };
}
