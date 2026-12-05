import { createHash, timingSafeEqual } from "node:crypto";

function digest(value: string): Buffer {
  return createHash("sha256").update(value).digest();
}

export function serverPasswordMatches(
  candidate: string,
  configuredPassword: string | undefined,
): boolean {
  if (configuredPassword === undefined) {
    return false;
  }
  return timingSafeEqual(digest(candidate), digest(configuredPassword));
}
