import bcrypt from "bcryptjs";
import { createHash, randomUUID } from "node:crypto";
import { chmod, rename, unlink, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export const SERVER_PASSWORD_FILE_NAME = "server-password";
export const SERVER_PASSWORD_BCRYPT_COST = 12;
export const SERVER_PASSWORD_BCRYPT_HASH_PATTERN =
  /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/;

export function formatServerPasswordPath(dataDir: string): string {
  return join(dataDir, SERVER_PASSWORD_FILE_NAME);
}

export function isServerPasswordHash(value: string): boolean {
  return SERVER_PASSWORD_BCRYPT_HASH_PATTERN.test(value);
}

export function hashServerPassword(
  password: string,
  cost: number = SERVER_PASSWORD_BCRYPT_COST,
): string {
  return bcrypt.hashSync(password, cost);
}

export function readServerPasswordHashSync(dataDir: string): string | null {
  let stored: string;
  try {
    stored = readFileSync(formatServerPasswordPath(dataDir), "utf8").trim();
  } catch {
    return null;
  }
  if (stored.length === 0) {
    return null;
  }
  if (!isServerPasswordHash(stored)) {
    throw new Error(
      `${formatServerPasswordPath(dataDir)} does not contain a bcrypt hash. Run \`bb server set-password\` to set the password again.`,
    );
  }
  return stored;
}

export async function writeServerPasswordHash(args: {
  dataDir: string;
  hash: string;
}): Promise<string> {
  const path = formatServerPasswordPath(args.dataDir);
  const temporary = `${path}.${randomUUID()}.tmp`;
  await writeFile(temporary, `${args.hash}\n`, { mode: 0o600, flag: "wx" });
  try {
    await chmod(temporary, 0o600);
    await rename(temporary, path);
  } catch (error) {
    await unlink(temporary).catch(() => undefined);
    throw error;
  }
  return path;
}

export function resolveServerPasswordHash(args: {
  envPassword: string | undefined;
  dataDir: string;
}): string | undefined {
  const envPassword = args.envPassword?.trim();
  if (envPassword !== undefined && envPassword.length > 0) {
    return hashServerPassword(envPassword);
  }
  return readServerPasswordHashSync(args.dataDir) ?? undefined;
}

const VERIFIED_PASSWORD_TTL_MS = 60_000;
const VERIFIED_PASSWORD_CACHE_MAX = 1024;
const verifiedPasswords = new Map<string, number>();

export function clearServerPasswordCache(): void {
  verifiedPasswords.clear();
}

export async function serverPasswordMatches(
  candidate: string,
  passwordHash: string | undefined,
): Promise<boolean> {
  if (passwordHash === undefined) {
    return false;
  }
  const cacheKey = createHash("sha256")
    .update(candidate)
    .update("\u0000")
    .update(passwordHash)
    .digest("hex");
  const now = Date.now();
  const expiresAt = verifiedPasswords.get(cacheKey);
  if (expiresAt !== undefined) {
    if (expiresAt > now) {
      return true;
    }
    verifiedPasswords.delete(cacheKey);
  }
  let matches = false;
  try {
    matches = await bcrypt.compare(candidate, passwordHash);
  } catch {
    return false;
  }
  if (matches) {
    if (verifiedPasswords.size >= VERIFIED_PASSWORD_CACHE_MAX) {
      const oldest = verifiedPasswords.keys().next();
      if (!oldest.done) {
        verifiedPasswords.delete(oldest.value);
      }
    }
    verifiedPasswords.set(cacheKey, now + VERIFIED_PASSWORD_TTL_MS);
  }
  return matches;
}
