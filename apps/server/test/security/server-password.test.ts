import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import WebSocket from "ws";
import { hashServerPassword } from "@bb/config/server-password";
import { createApp } from "../../src/server.js";
import {
  createTestAppHarness,
  createTestDaemonHostKey,
  localAuthorization,
  startTestServer,
  type RunningTestServer,
  type TestAppHarness,
} from "../helpers/test-app.js";

const LAN_PEER = "192.168.1.20";
const LAN_HOST = `${LAN_PEER}:3334`;
const PASSWORD = "hunter2 secret";
const PASSWORD_HASH = hashServerPassword(PASSWORD, 4);

interface Harness {
  harness: TestAppHarness;
  app: ReturnType<typeof createApp>["app"];
}

const cleanups: (() => Promise<void>)[] = [];

afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!();
});

async function createHarness(
  config: Record<string, unknown> = {},
): Promise<Harness> {
  const harness = await createTestAppHarness(config);
  const staticDir = await mkdtemp(join(tmpdir(), "bb-server-password-"));
  await writeFile(
    join(staticDir, "index.html"),
    "<!doctype html><html><head></head><body></body></html>",
  );
  const { app } = createApp(harness.deps, { staticDir });
  cleanups.push(async () => {
    await harness.cleanup();
    await rm(staticDir, { recursive: true, force: true });
  });
  return { harness, app };
}

function send(
  target: Harness,
  path: string,
  args: {
    peer?: string;
    host?: string;
    method?: string;
    headers?: Record<string, string>;
    body?: unknown;
  } = {},
): Promise<Response> {
  const peer = args.peer ?? LAN_PEER;
  const host = args.host ?? LAN_HOST;
  const headers = new Headers(args.headers);
  headers.set("host", host);
  if (args.body !== undefined) headers.set("content-type", "application/json");
  return Promise.resolve(
    target.app.fetch(
      new Request(`http://${host}${path}`, {
        method: args.method ?? "GET",
        headers,
        ...(args.body === undefined ? {} : { body: JSON.stringify(args.body) }),
      }),
      { incoming: { socket: { remoteAddress: peer } } },
    ),
  );
}

function basicHeader(password: string, user = "bb"): string {
  return `Basic ${Buffer.from(`${user}:${password}`).toString("base64")}`;
}

function cookieFrom(response: Response): string {
  const header = response.headers.get("set-cookie");
  if (header === null) throw new Error("expected a session cookie");
  return header.split(";", 1)[0]!;
}

describe("server password unset (the default)", () => {
  it("keeps open access exactly as before", async () => {
    const target = await createHarness();
    expect((await send(target, "/api/v1/projects")).status).toBe(200);
    const session = await send(target, "/api/v1/access/session");
    expect(await session.json()).toMatchObject({ via: "open" });
  });

  it("refuses every password credential and password sign-in", async () => {
    const target = await createHarness();
    const attempted = await send(target, "/api/v1/access/password", {
      method: "POST",
      body: { password: PASSWORD },
    });
    expect(attempted.status).toBe(401);
    expect(await attempted.json()).toMatchObject({ code: "invalid_password" });
    expect(
      (
        await send(target, "/api/v1/projects", {
          headers: { authorization: `Bearer ${PASSWORD}` },
        })
      ).status,
    ).toBe(200);
  });
});

describe("server password set", () => {
  it("refuses anonymous API and shell requests from any peer", async () => {
    const target = await createHarness({ serverPassword: PASSWORD_HASH });
    for (const peer of [LAN_PEER, "127.0.0.1"]) {
      const response = await send(target, "/api/v1/projects", { peer });
      expect(response.status, peer).toBe(401);
      expect(await response.json()).toMatchObject({
        code: "unauthenticated",
      });
      expect(response.headers.get("www-authenticate")).toContain("Basic");
      const shell = await send(target, "/", { peer });
      expect(shell.status, peer).toBe(401);
      expect(shell.headers.get("www-authenticate")).toContain("Basic");
      expect((await send(target, "/assets/missing.js", { peer })).status).toBe(
        401,
      );
    }
    const signedShell = await send(target, "/", {
      headers: { authorization: basicHeader(PASSWORD) },
    });
    expect(signedShell.status).toBe(200);
    expect(await signedShell.text()).toContain('{"authenticated":true}');
    expect((await send(target, "/health", { peer: LAN_PEER })).status).toBe(
      200,
    );
  });

  it("still lets the server machine in with its local token", async () => {
    const target = await createHarness({ serverPassword: PASSWORD_HASH });
    const loopback = { peer: "127.0.0.1", host: "127.0.0.1:3334" };
    expect((await send(target, "/api/v1/projects", loopback)).status).toBe(401);
    expect(
      (
        await send(target, "/api/v1/projects", {
          ...loopback,
          headers: {
            authorization: await localAuthorization(
              target.harness.config.dataDir,
            ),
          },
        })
      ).status,
    ).toBe(200);
  });

  it("signs a client in with a Basic or Bearer password", async () => {
    const target = await createHarness({ serverPassword: PASSWORD_HASH });
    const accepted: Record<string, string>[] = [
      { authorization: `Bearer ${PASSWORD}` },
      { authorization: basicHeader(PASSWORD) },
      { authorization: basicHeader(PASSWORD, "anyone") },
      { authorization: basicHeader(PASSWORD, "") },
    ];
    for (const headers of accepted) {
      const response = await send(target, "/api/v1/projects", { headers });
      expect(response.status, JSON.stringify(headers)).toBe(200);
    }
    const session = await send(target, "/api/v1/access/session", {
      headers: { authorization: basicHeader(PASSWORD) },
    });
    expect(await session.json()).toMatchObject({
      authenticated: true,
      via: "password",
    });
  });

  it("refuses wrong, malformed, and unrelated credentials", async () => {
    const target = await createHarness({ serverPassword: PASSWORD_HASH });
    const refused: Record<string, string>[] = [
      { authorization: `Bearer ${PASSWORD}x` },
      { authorization: `Bearer x${PASSWORD}` },
      { authorization: `Bearer ${PASSWORD.toUpperCase()}` },
      { authorization: basicHeader("wrong") },
      { authorization: basicHeader(`${PASSWORD} `) },
      {
        authorization: `Basic ${Buffer.from("no-colon").toString("base64")}`,
      },
      { authorization: "Bearer bbl_guessed" },
    ];
    for (const headers of refused) {
      const response = await send(target, "/api/v1/projects", { headers });
      expect(response.status, JSON.stringify(headers)).toBe(401);
    }
  });

  it("keeps machine host keys and bb connect gate verdicts working", async () => {
    const target = await createHarness({ serverPassword: PASSWORD_HASH });
    expect(
      (
        await send(target, "/api/v1/projects", {
          headers: { authorization: `Bearer ${createTestDaemonHostKey()}` },
        })
      ).status,
    ).toBe(200);
    const marker = target.harness.deps.access.tunnelMarker;
    expect(
      (
        await send(target, "/api/v1/access/pairings", {
          method: "POST",
          headers: {
            "x-bb-tunnel-marker": marker,
            "x-bb-gate-auth": "session",
          },
        })
      ).status,
    ).toBe(200);
  });

  it("signs a browser in with the password and sets a session cookie", async () => {
    const target = await createHarness({ serverPassword: PASSWORD_HASH });
    const signedIn = await send(target, "/api/v1/access/password", {
      method: "POST",
      headers: { origin: `http://${LAN_HOST}` },
      body: { password: PASSWORD },
    });
    expect(signedIn.status).toBe(200);
    expect(await signedIn.json()).toMatchObject({
      authenticated: true,
      via: "password",
    });
    const setCookie = signedIn.headers.get("set-cookie") ?? "";
    expect(setCookie).toMatch(/^bb_session_3334=bbs_/u);
    expect(setCookie).toContain("HttpOnly");
    const cookie = cookieFrom(signedIn);
    expect(
      (await send(target, "/api/v1/projects", { headers: { cookie } })).status,
    ).toBe(200);
    const shell = await (
      await send(target, "/", { headers: { cookie } })
    ).text();
    expect(shell).toContain('{"authenticated":true}');
  });

  it("refuses wrong passwords and throttles repeated guesses", async () => {
    const target = await createHarness({ serverPassword: PASSWORD_HASH });
    const guess = () =>
      send(target, "/api/v1/access/password", {
        method: "POST",
        body: { password: "guess" },
      });
    for (let attempt = 0; attempt < 10; attempt += 1) {
      const wrong = await guess();
      expect(wrong.status).toBe(401);
      expect(await wrong.json()).toMatchObject({ code: "invalid_password" });
    }
    const throttled = await guess();
    expect(throttled.status).toBe(429);
    expect(await throttled.json()).toMatchObject({
      code: "password_rate_limited",
    });
    const right = await send(target, "/api/v1/access/password", {
      method: "POST",
      body: { password: PASSWORD },
    });
    expect(right.status).toBe(200);
  });

  it("does not leak the password in any response body", async () => {
    const target = await createHarness({ serverPassword: PASSWORD_HASH });
    const responses = await Promise.all([
      send(target, "/api/v1/projects"),
      send(target, "/api/v1/access/password", {
        method: "POST",
        body: { password: "wrong" },
      }),
      send(target, "/api/v1/projects", {
        headers: { authorization: basicHeader("wrong") },
      }),
    ]);
    for (const response of responses) {
      expect(response.status).toBe(401);
      expect(await response.text()).not.toContain(PASSWORD);
    }
  });
});

describe("server password on a real listener", () => {
  let server: RunningTestServer | undefined;

  afterEach(async () => {
    await server?.close();
    server = undefined;
  });

  async function socketOutcome(
    url: string,
    headers: Record<string, string>,
  ): Promise<"opened" | number> {
    const socket = new WebSocket(url, { headers });
    const outcome = await new Promise<"opened" | number>((resolve) => {
      socket.once("open", () => resolve("opened"));
      socket.once("unexpected-response", (_request, response) => {
        response.resume();
        resolve(response.statusCode ?? 0);
      });
      socket.once("error", () => resolve(0));
    });
    socket.close();
    return outcome;
  }

  it("refuses an unauthenticated realtime socket and accepts the password", async () => {
    server = await startTestServer({ serverPassword: PASSWORD_HASH });
    const port = new URL(server.baseUrl).port;
    expect(await socketOutcome(`ws://127.0.0.1:${port}/ws`, {})).toBe(401);
    expect(
      await socketOutcome(`ws://127.0.0.1:${port}/ws`, {
        authorization: basicHeader(PASSWORD),
      }),
    ).toBe("opened");
    expect(
      await socketOutcome(`ws://127.0.0.1:${port}/ws`, {
        authorization: `Bearer ${PASSWORD}`,
      }),
    ).toBe("opened");
  });
});
