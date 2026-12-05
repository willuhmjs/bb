export const PASSWORD_FAILURE_WINDOW_MS = 5 * 60_000;
export const MAX_PASSWORD_FAILURES = 10;

export interface AttemptThrottle {
  blocked(key: string): number | null;
  recordFailure(key: string): void;
  clear(key: string): void;
}

interface CreateAttemptThrottleArgs {
  maxFailures: number;
  windowMs: number;
  now?: () => number;
}

export function createAttemptThrottle(
  args: CreateAttemptThrottleArgs,
): AttemptThrottle {
  const now = args.now ?? Date.now;
  const failuresByKey = new Map<string, number[]>();

  const recentFailures = (key: string, at: number): number[] => {
    const failures = failuresByKey.get(key);
    if (failures === undefined) return [];
    const recent = failures.filter((failedAt) => at - failedAt < args.windowMs);
    if (recent.length === 0) failuresByKey.delete(key);
    else failuresByKey.set(key, recent);
    return recent;
  };

  return {
    blocked(key) {
      const at = now();
      const failures = recentFailures(key, at);
      if (failures.length < args.maxFailures) return null;
      const expiresAt = failures[0]! + args.windowMs;
      return Math.max(expiresAt, at);
    },
    recordFailure(key) {
      const at = now();
      const failures = recentFailures(key, at);
      failures.push(at);
      failuresByKey.set(key, failures);
    },
    clear(key) {
      failuresByKey.delete(key);
    },
  };
}
