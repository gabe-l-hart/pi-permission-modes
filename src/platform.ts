/**
 * Platform detection beyond `process.platform`'s stock set.
 *
 * Node reports `android` on Termux (and on any native Android Node), a
 * value `@anthropic-ai/sandbox-runtime` does not know: its `getPlatform()`
 * maps only darwin/linux/win32 and calls everything else `unknown`, so
 * `isSupportedPlatform()` rejects Android outright. An Android kernel is a
 * Linux kernel, and the runtime's Linux backend (bubblewrap, seccomp,
 * socat bridge) is the right one when the device allows it - so Android is
 * normalized to `linux` for the runtime and for the extension's own
 * Linux-only branches.
 *
 * Normalizing the string alone is not enough: stock Android kernels and
 * SELinux commonly block the primitives bubblewrap needs (unprivileged
 * user namespaces, and a readable /proc/sys/kernel/overflowuid), so the
 * sandbox is probed first and only normalized when the probe passes; a
 * failed probe degrades with a Termux-specific reason instead of a false
 * "ready". See docs/sandbox.md#termux.
 */

import { spawnSync } from "node:child_process";

export function isAndroidPlatform(platform: string = process.platform): boolean {
  return platform === "android";
}

/** Termux, by its environment markers; true even after the platform flip. */
export function isTermuxEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(env.TERMUX_VERSION) || (env.PREFIX?.includes("/com.termux/") ?? false);
}

export function isTermux(platform: string = process.platform, env: NodeJS.ProcessEnv = process.env): boolean {
  return isAndroidPlatform(platform) || isTermuxEnv(env);
}

/** The platform the runtime and the Linux-only branches should act on. */
export function effectivePlatform(platform: string = process.platform): NodeJS.Platform {
  return (platform === "android" ? "linux" : platform) as NodeJS.Platform;
}

export function isLinuxLike(platform: string = process.platform): boolean {
  return effectivePlatform(platform) === "linux";
}

/**
 * Point `process.platform` at `linux` so `@anthropic-ai/sandbox-runtime`'s
 * own platform switch (and every other `process.platform` read after the
 * sandbox init) takes the Linux path. The descriptor is configurable on
 * Node; returns whether the flip took. Only ever flips `android`.
 */
export function normalizeProcessPlatformForSandbox(): boolean {
  if (process.platform !== "android") return false;
  try {
    Object.defineProperty(process, "platform", { value: "linux" });
  } catch {
    return false;
  }
  return process.platform === "linux";
}

export type ProbeOutcome = "ok" | "missing" | "fail";

export interface TermuxProbeHooks {
  /** `unshare --user --map-root-user true` on this device. */
  unshare?: () => ProbeOutcome;
  /** A real `bwrap --ro-bind / / true` run on this device (`--version` alone short-circuits before the overflowuid read and proves nothing). */
  bwrap?: () => ProbeOutcome;
}

export interface TermuxProbeResult {
  ok: boolean;
  /** Footer reason when `ok` is false. */
  warn: string;
}

/**
 * What a probe means. `unshare` failing is the kernel refusing user
 * namespaces; a real `bwrap` run failing (it dies reading overflowuid
 * before it creates any namespace) means stock bubblewrap cannot start
 * here at all. A missing `unshare` is inconclusive - the bwrap probe decides.
 */
export function termuxSandboxVerdict(unshare: ProbeOutcome, bwrap: ProbeOutcome): TermuxProbeResult {
  // A missing `unshare` is inconclusive: a working `bwrap --version` is
  // enough to take the Linux path (a later wrap failure gets the Termux hint).
  if (bwrap === "ok" && unshare !== "fail") return { ok: true, warn: "" };
  if (unshare === "fail" && bwrap !== "ok") {
    return {
      ok: false,
      warn: "sandbox unsupported on Termux: this kernel does not allow unprivileged user namespaces, and bubblewrap cannot start (it cannot read /proc/sys/kernel/overflowuid)",
    };
  }
  if (unshare === "fail") {
    return { ok: false, warn: "sandbox unsupported on Termux: this kernel does not allow unprivileged user namespaces (unshare --user fails), which bubblewrap needs" };
  }
  if (bwrap === "missing") {
    return { ok: false, warn: "sandbox unsupported on Termux: bubblewrap (bwrap) not found" };
  }
  return {
    ok: false,
    warn: "sandbox unsupported on Termux: bubblewrap cannot start (it cannot read /proc/sys/kernel/overflowuid under Android SELinux)",
  };
}

function probeCommand(cmd: string, args: string[]): ProbeOutcome {
  const r = spawnSync(cmd, args, { stdio: "ignore", timeout: 5_000 });
  if (r.error) return r.error.code === "ENOENT" ? "missing" : "fail";
  return r.status === 0 ? "ok" : "fail";
}

/** Probe whether the bubblewrap sandbox can run on this Android device. */
export function probeTermuxSandbox(hooks: TermuxProbeHooks = {}): TermuxProbeResult {
  const unshare = (hooks.unshare ?? (() => probeCommand("unshare", ["--user", "--map-root-user", "true"])))();
  const bwrap = (hooks.bwrap ?? (() => probeCommand("bwrap", ["--ro-bind", "/", "/", "true"])))();
  return termuxSandboxVerdict(unshare, bwrap);
}
