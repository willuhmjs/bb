import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  clearServerPasswordCache,
  formatServerPasswordPath,
  hashServerPassword,
  isServerPasswordHash,
  readServerPasswordHashSync,
  resolveServerPasswordHash,
  serverPasswordMatches,
  writeServerPasswordHash,
} from "../src/server-password.js";

const TEST_COST = 4;
const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  clearServerPasswordCache();
  while (cleanups.length > 0) await cleanups.pop()!();
});

async function tempDataDir(): Promise<string> {
  const dataDir = await mkdtemp(join(tmpdir(), "bb-server-password-"));
  cleanups.push(() => rm(dataDir, { recursive: true, force: true }));
  return dataDir;
}

describe("hashServerPassword", () => {
  it("produces a bcrypt hash the matchers accept", () => {
    const hash = hashServerPassword("hunter2", TEST_COST);
    expect(isServerPasswordHash(hash)).toBe(true);
  });

  it("hashes long passwords with bcrypt's own truncation", async () => {
    const long = `${"x".repeat(72)}suffix`;
    const hash = hashServerPassword(long, TEST_COST);
    expect(isServerPasswordHash(hash)).toBe(true);
    expect(await serverPasswordMatches(long, hash)).toBe(true);
  });
});

describe("password file", () => {
  it("writes mode 0600 and reads the hash back", async () => {
    const dataDir = await tempDataDir();
    const hash = hashServerPassword("hunter2", TEST_COST);
    const path = await writeServerPasswordHash({ dataDir, hash });
    expect(path).toBe(formatServerPasswordPath(dataDir));
    expect((await stat(path)).mode & 0o777).toBe(0o600);
    expect((await readFile(path, "utf8")).trim()).toBe(hash);
    expect(readServerPasswordHashSync(dataDir)).toBe(hash);
  });

  it("returns null when missing or empty", async () => {
    const dataDir = await tempDataDir();
    expect(readServerPasswordHashSync(dataDir)).toBeNull();
    await writeFile(formatServerPasswordPath(dataDir), "\n", "utf8");
    expect(readServerPasswordHashSync(dataDir)).toBeNull();
  });

  it("throws when the file holds a plaintext password", async () => {
    const dataDir = await tempDataDir();
    await writeFile(formatServerPasswordPath(dataDir), "hunter2\n", "utf8");
    expect(() => readServerPasswordHashSync(dataDir)).toThrow(/set-password/);
  });
});

describe("resolveServerPasswordHash", () => {
  it("hashes a raw environment password and prefers it over the file", async () => {
    const dataDir = await tempDataDir();
    await writeServerPasswordHash({
      dataDir,
      hash: hashServerPassword("from-file", TEST_COST),
    });
    const resolved = resolveServerPasswordHash({
      envPassword: " from-env ",
      dataDir,
    });
    expect(resolved).toBeDefined();
    expect(await serverPasswordMatches("from-env", resolved)).toBe(true);
    expect(await serverPasswordMatches("from-file", resolved)).toBe(false);
  });

  it("falls back to the stored hash when the environment is blank", async () => {
    const dataDir = await tempDataDir();
    await writeServerPasswordHash({
      dataDir,
      hash: hashServerPassword("from-file", TEST_COST),
    });
    const resolved = resolveServerPasswordHash({
      envPassword: "   ",
      dataDir,
    });
    expect(await serverPasswordMatches("from-file", resolved)).toBe(true);
  });

  it("returns undefined when nothing is configured", async () => {
    const dataDir = await tempDataDir();
    expect(
      resolveServerPasswordHash({ envPassword: undefined, dataDir }),
    ).toBeUndefined();
  });
});

describe("serverPasswordMatches", () => {
  it("matches the right password and rejects wrong ones", async () => {
    const hash = hashServerPassword("correct horse", TEST_COST);
    expect(await serverPasswordMatches("correct horse", hash)).toBe(true);
    expect(await serverPasswordMatches("correct horse", hash)).toBe(true);
    expect(await serverPasswordMatches("nope", hash)).toBe(false);
    expect(await serverPasswordMatches("", hash)).toBe(false);
    expect(await serverPasswordMatches("correct horse", undefined)).toBe(false);
  });

  it("does not throw on candidates past the bcrypt input limit", async () => {
    const hash = hashServerPassword("hunter2", TEST_COST);
    expect(await serverPasswordMatches("x".repeat(200), hash)).toBe(false);
  });
});
