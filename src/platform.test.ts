import assert from "node:assert/strict";
import test from "node:test";
import { effectivePlatform, isAndroidPlatform, isLinuxLike, isTermux, isTermuxEnv, probeTermuxSandbox, termuxSandboxVerdict } from "./platform.ts";

test("effectivePlatform: android becomes linux, everything else passes through", () => {
  assert.equal(effectivePlatform("android"), "linux");
  assert.equal(effectivePlatform("linux"), "linux");
  assert.equal(effectivePlatform("darwin"), "darwin");
  assert.equal(effectivePlatform("win32"), "win32");
  assert.ok(isAndroidPlatform("android"));
  assert.ok(!isAndroidPlatform("linux"));
  assert.ok(isLinuxLike("android"));
  assert.ok(!isLinuxLike("darwin"));
});

test("isTermux: the android platform, or the Termux environment markers", () => {
  assert.ok(isTermux("android", {}));
  assert.ok(isTermux("linux", { TERMUX_VERSION: "0.118.3" }));
  assert.ok(isTermux("linux", { PREFIX: "/data/data/com.termux/files/usr" }));
  assert.ok(!isTermux("linux", { PREFIX: "/usr" }));
  assert.ok(!isTermux("darwin", {}));
  assert.ok(isTermuxEnv({ TERMUX_VERSION: "0.118.3" }));
  assert.ok(!isTermuxEnv({}));
});

test("termuxSandboxVerdict: only both probes passing is ok", () => {
  assert.deepEqual(termuxSandboxVerdict("ok", "ok"), { ok: true, warn: "" });
  // The stock-device case: no user namespaces, and bwrap cannot start.
  const both = termuxSandboxVerdict("fail", "fail");
  assert.equal(both.ok, false);
  assert.match(both.warn, /Termux/);
  assert.match(both.warn, /user namespaces/);
  assert.match(both.warn, /overflowuid/);
  // Kernel alone blocks it.
  assert.match(termuxSandboxVerdict("fail", "ok").warn, /user namespaces/);
  // bwrap alone cannot start (SELinux hiding overflowuid).
  const bwrap = termuxSandboxVerdict("ok", "fail");
  assert.equal(bwrap.ok, false);
  assert.match(bwrap.warn, /overflowuid/);
  // A missing unshare is inconclusive: bwrap decides.
  assert.equal(termuxSandboxVerdict("missing", "ok").ok, true);
  assert.match(termuxSandboxVerdict("missing", "fail").warn, /overflowuid/);
  assert.match(termuxSandboxVerdict("missing", "missing").warn, /not found/);
});

test("probeTermuxSandbox: injected probe results drive the verdict", () => {
  assert.equal(probeTermuxSandbox({ unshare: () => "ok", bwrap: () => "ok" }).ok, true);
  const bad = probeTermuxSandbox({ unshare: () => "fail", bwrap: () => "fail" });
  assert.equal(bad.ok, false);
  assert.match(bad.warn, /sandbox unsupported on Termux/);
});
