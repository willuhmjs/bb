import { describe, expect, it } from "vitest";
import { createAttemptThrottle } from "../../src/services/access/attempt-throttle.js";

describe("attempt throttle", () => {
  it("blocks a key only after the failure budget and only within the window", () => {
    let clock = 1_000;
    const throttle = createAttemptThrottle({
      maxFailures: 3,
      windowMs: 5_000,
      now: () => clock,
    });
    expect(throttle.blocked("a")).toBeNull();
    throttle.recordFailure("a");
    throttle.recordFailure("a");
    expect(throttle.blocked("a")).toBeNull();
    throttle.recordFailure("a");
    expect(throttle.blocked("a")).toBe(6_000);
    expect(throttle.blocked("b")).toBeNull();
    clock = 6_500;
    expect(throttle.blocked("a")).toBeNull();
  });

  it("clears failures on success and never grows the window past pruning", () => {
    let clock = 1_000;
    const throttle = createAttemptThrottle({
      maxFailures: 2,
      windowMs: 5_000,
      now: () => clock,
    });
    throttle.recordFailure("a");
    throttle.recordFailure("a");
    expect(throttle.blocked("a")).toBe(6_000);
    throttle.clear("a");
    expect(throttle.blocked("a")).toBeNull();
    throttle.recordFailure("a");
    clock = 7_000;
    throttle.recordFailure("a");
    expect(throttle.blocked("a")).toBeNull();
  });
});
