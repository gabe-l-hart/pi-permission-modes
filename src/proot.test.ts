import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { buildProotArgv, buildProotBinds, prootAvailable } from "./proot.ts";
import { createProotBashOps } from "./sandbox.ts";

const hide = { dir: "/hide/dir", file: "/hide/file" };
const opts = { rootfs: "/rootfs", hide, platform: "android" as const, env: { PREFIX: "/data/usr" }, exists: () => true, isDir: () => true };

test("buildProotBinds: system binds first, then writable, denyRead hides, allowRead last", () => {
  const profile = { enabled: true, writable: true, allowWrite: ["."], denyRead: ["~/.ssh"], allowRead: ["~/.ssh/config"] };
  const binds = buildProotBinds(profile, "/proj", opts);
  const ssh = path.join(os.homedir(), ".ssh");
  assert.ok(binds.indexOf("/data/usr:/data/usr") < binds.indexOf("/proj:/proj"), "PREFIX bound before the project");
  assert.ok(binds.indexOf("/proj:/proj") < binds.indexOf(`/hide/dir:${ssh}`), "denyRead hide comes after writable binds");
  assert.ok(binds.indexOf(`/hide/dir:${ssh}`) < binds.indexOf(`${path.join(ssh, "config")}:${path.join(ssh, "config")}`), "allowRead re-opens after the hide");
});

test("buildProotBinds: a denied file hides behind the empty file; missing paths are skipped", () => {
  const profile = { enabled: true, writable: true, denyRead: ["~/secret.txt", "~/gone"] };
  const secret = path.join(os.homedir(), "secret.txt");
  const binds = buildProotBinds(profile, "/proj", { ...opts, exists: (p) => !p.endsWith("/gone"), isDir: () => false });
  assert.ok(binds.includes(`/hide/file:${secret}`));
  assert.ok(!binds.some((b) => b.endsWith("/gone")));
});

test("buildProotBinds: non-Android platforms skip the Android system binds", () => {
  const binds = buildProotBinds({ enabled: true, writable: true }, "/proj", { ...opts, platform: "linux" });
  assert.ok(!binds.includes("/apex:/apex"));
  assert.ok(!binds.includes("/data/usr:/data/usr"));
});

test("buildProotArgv: kill-on-exit, rootfs, binds, -w, then bash -c", () => {
  const argv = buildProotArgv({ enabled: true, writable: true }, "/proj", "echo hi", opts);
  assert.equal(argv[0], "--kill-on-exit");
  assert.equal(argv[1], "-r");
  assert.equal(argv[2], "/rootfs");
  assert.equal(argv[argv.indexOf("-w") + 1], "/proj");
  assert.deepEqual(argv.slice(-3), ["bash", "-c", "echo hi"]);
});

test("prootAvailable: honors the injected runner", () => {
  assert.equal(prootAvailable(() => ({ status: 0 })), true);
  assert.equal(prootAvailable(() => ({ status: 1 })), false);
  assert.equal(prootAvailable(() => { throw new Error("ENOENT"); }), false);
});

// --- Device integration: only where proot actually runs. ---

const hasProot = prootAvailable();
// Mirror SandboxController.initProotBackend's on-disk setup.
const base = path.join(os.tmpdir(), "pi");
mkdirSync(base, { recursive: true, mode: 0o700 });
mkdirSync(path.join(base, "proot-root"), { recursive: true });
chmodSync(path.join(base, "proot-root"), 0o555);
mkdirSync(path.join(base, "proot-hide"), { recursive: true, mode: 0o700 });
writeFileSync(path.join(base, "proot-hide-file"), "", { flag: "w", mode: 0o600 });
const setup = { rootfs: path.join(base, "proot-root"), hide: { dir: path.join(base, "proot-hide"), file: path.join(base, "proot-hide-file") } };
const run = (command: string, cwd: string, profile: Parameters<typeof buildProotBinds>[0]) =>
  createProotBashOps(profile, setup).exec(command, cwd, { onData: () => {}, signal: undefined as never, timeout: 15 });

test("proot exec: runs a command in the guest rootfs", async () => {
  if (!hasProot || process.platform !== "android") return;
  const { exitCode } = await run("echo hello; test -d /data/data/com.termux/files/usr && echo prefix-bound", process.cwd(), { enabled: true, writable: true, allowWrite: ["."] });
  assert.equal(exitCode, 0);
});

test("proot exec: denyRead hides a directory, unbound paths do not exist", async () => {
  if (!hasProot || process.platform !== "android") return;
  const dir = mkdtempSync(path.join(os.tmpdir(), "proot-deny-"));
  try {
    writeFileSync(path.join(dir, "secret.txt"), "top-secret");
    const out = await new Promise<{ text: string; exitCode: number | null }>(async (resolve) => {
      let text = "";
      const r = await createProotBashOps({ enabled: true, writable: true, allowWrite: ["."], denyRead: [dir] }, setup).exec(`ls ${dir} 2>&1; cat ${dir}/secret.txt 2>&1`, process.cwd(), { onData: (b) => (text += String(b)), signal: undefined as never, timeout: 15 });
      resolve({ text, exitCode: r.exitCode });
    });
    assert.doesNotMatch(out.text, /top-secret/); // the content never leaks
    assert.match(out.text, /No such file or directory/); // cat fails: the hide dir has no entry
    assert.equal(out.exitCode, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("proot exec: loopback network passes through unfiltered (documented limitation)", async () => {
  if (!hasProot || process.platform !== "android") return;
  const server = spawn("python3", ["-m", "http.server", "18777", "--bind", "127.0.0.1"], { cwd: os.tmpdir(), stdio: "ignore" });
  try {
    await new Promise((r) => setTimeout(r, 1000));
    const { exitCode } = await run("python3 -c \"import socket; print(socket.create_connection(('127.0.0.1', 18777), 3) is not None)\"", os.tmpdir(), { enabled: true, writable: true, allowWrite: ["."] });
    assert.equal(exitCode, 0, "proot does not filter the network");
  } finally {
    server.kill();
  }
});

test("proot exec: a missing cwd is an error before proot starts", async () => {
  if (!hasProot) return;
  await assert.rejects(run("true", "/definitely/not/here", { enabled: true, writable: true }), /Working directory does not exist/);
  assert.ok(!existsSync("/definitely/not/here"));
});
