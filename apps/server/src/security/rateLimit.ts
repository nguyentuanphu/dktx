export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterMs: number;
}

const LOCKOUT_THRESHOLD = 5;
const LOCKOUT_BASE_MS = 30_000;
const LOCKOUT_MAX_MS = 3_600_000;
const MAX_TRACKED_KEYS = 10_000;

/**
 * In-memory sliding-window rate limiter keyed by client IP, route, or principal.
 */
export class SlidingRateLimiter {
  private readonly events = new Map<string, number[]>();

  /**
   * Checks whether `key` is permitted up to `max` requests within `windowMs`
   * ending at `nowMs`. Allowed requests are recorded in the window.
   */
  check(
    key: string,
    max: number,
    windowMs: number,
    nowMs: number = Date.now(),
  ): RateLimitResult {
    if (max <= 0 || windowMs <= 0) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterMs: Math.max(0, windowMs),
      };
    }

    if (this.events.size >= MAX_TRACKED_KEYS && !this.events.has(key)) {
      this.prune(windowMs, nowMs);
    }

    const cutoff = nowMs - windowMs;
    const existing = this.events.get(key) ?? [];
    let firstValidIdx = 0;
    while (firstValidIdx < existing.length && existing[firstValidIdx] <= cutoff) {
      firstValidIdx += 1;
    }
    const active =
      firstValidIdx > 0 ? existing.slice(firstValidIdx) : existing;

    if (active.length >= max) {
      this.events.set(key, active);
      const retryAfterMs = Math.max(1, active[0] + windowMs - nowMs);
      return {
        allowed: false,
        remaining: 0,
        retryAfterMs,
      };
    }

    active.push(nowMs);
    this.events.set(key, active);

    return {
      allowed: true,
      remaining: Math.max(0, max - active.length),
      retryAfterMs: 0,
    };
  }

  /**
   * Clears tracked request timestamps for a specific key.
   */
  reset(key: string): void {
    this.events.delete(key);
  }

  /**
   * Removes entries with no timestamps newer than `nowMs - maxAgeMs`.
   */
  prune(maxAgeMs: number, nowMs: number = Date.now()): number {
    const cutoff = nowMs - maxAgeMs;
    let removed = 0;
    for (const [key, timestamps] of this.events.entries()) {
      const latest = timestamps[timestamps.length - 1];
      if (latest === undefined || latest <= cutoff) {
        this.events.delete(key);
        removed += 1;
      }
    }
    return removed;
  }
}

/**
 * Computes exponential backoff lockout duration in milliseconds for `failedCount`.
 * Returns 0 when below the threshold (5 failed attempts), then doubles from 30s up to 1h.
 */
export function computeLockoutDurationMs(failedCount: number): number {
  if (!Number.isFinite(failedCount) || failedCount < LOCKOUT_THRESHOLD) {
    return 0;
  }
  const exponent = Math.min(20, Math.floor(failedCount) - LOCKOUT_THRESHOLD);
  return Math.min(LOCKOUT_MAX_MS, LOCKOUT_BASE_MS * 2 ** exponent);
}

/**
 * Computes the ISO-8601 lockout expiration timestamp for `failedCount`,
 * or `null` if the account should not be locked yet.
 */
export function computeLockoutEnd(
  failedCount: number,
  nowMs: number = Date.now(),
): string | null {
  const durationMs = computeLockoutDurationMs(failedCount);
  if (durationMs <= 0) {
    return null;
  }
  return new Date(nowMs + durationMs).toISOString();
}
