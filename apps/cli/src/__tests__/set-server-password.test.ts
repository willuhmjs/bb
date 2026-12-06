import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  isServerPasswordHash,
  serverPasswordMatches,
} from "@bb/config/server-password";
import { setServerPassword } from "../commands/server.js";

const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

describe("setServerPassword", () => {
  it("writes a bcrypt hash at mode 0600 that verifies the password", async () => {
    const dataDir = await mkdtemp(join(tmpdir(), "bb-set-password-"));
    cleanups.push(() => rm(dataDir, { recursive: true, force: true }));
    const path = await setServerPassword({
      dataDir,
      password: "hunter2 secret",
    });
    expect(path).toBe(join(dataDir, "server-password"));
    expect((await stat(path)).mode & 0o777).toBe(0o600);
    const stored = (await readFile(path, "utf8")).trim();
    expect(isServerPasswordHash(stored)).toBe(true);
    expect(await serverPasswordMatches("hunter2 secret", stored)).toBe(true);
    expect(await serverPasswordMatches("nope", stored)).toBe(false);
  });
});
