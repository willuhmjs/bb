import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { resolveServerAuthorization } from "../server-auth.js";

const REMOTE_URL = "http://100.64.1.2:38886";

describe("resolveServerAuthorization with BB_SERVER_PASSWORD", () => {
  let dataDir: string;
  const originalPassword = process.env.BB_SERVER_PASSWORD;
  const originalDataDir = process.env.BB_DATA_DIR;

  beforeEach(() => {
    dataDir = mkdtempSync(join(tmpdir(), "bb-cli-server-auth-"));
    process.env.BB_DATA_DIR = dataDir;
    delete process.env.BB_SERVER_PASSWORD;
  });

  afterEach(() => {
    rmSync(dataDir, { recursive: true, force: true });
    if (originalPassword === undefined) {
      delete process.env.BB_SERVER_PASSWORD;
    } else {
      process.env.BB_SERVER_PASSWORD = originalPassword;
    }
    if (originalDataDir === undefined) {
      delete process.env.BB_DATA_DIR;
    } else {
      process.env.BB_DATA_DIR = originalDataDir;
    }
  });

  it("presents the password to a remote server", () => {
    process.env.BB_SERVER_PASSWORD = "hunter2";
    expect(resolveServerAuthorization(REMOTE_URL)).toEqual({
      kind: "password",
      authorization: "Bearer hunter2",
    });
  });

  it("presents nothing when the variable is unset or empty", () => {
    expect(resolveServerAuthorization(REMOTE_URL)).toEqual({ kind: "none" });
    process.env.BB_SERVER_PASSWORD = "";
    expect(resolveServerAuthorization(REMOTE_URL)).toEqual({ kind: "none" });
  });

  it("falls back to the password on loopback when no local token exists", () => {
    process.env.BB_SERVER_PASSWORD = "hunter2";
    expect(
      resolveServerAuthorization("http://127.0.0.1:38886/api/v1/projects"),
    ).toEqual({ kind: "password", authorization: "Bearer hunter2" });
  });

  it("refuses to invent an authorization for an unparseable url", () => {
    process.env.BB_SERVER_PASSWORD = "hunter2";
    expect(resolveServerAuthorization("not a url")).toEqual({ kind: "none" });
  });
});
