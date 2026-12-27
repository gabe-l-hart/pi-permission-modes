/**
 * proot backend for Termux (Android).
 *
 * Bubblewrap cannot run on stock Android (no unprivileged user namespaces,
 * SELinux hides /proc/sys/kernel/overflowuid), but `proot` - a ptrace-based
 * user-space chroot - works unprivileged. What it can enforce is PATH
 * VISIBILITY only: the guest rootfs shows nothing but the binds, so
 * unbound paths do not exist and `denyRead` entries can be hidden behind
 * empty binds. What it cannot enforce, and this module never claims:
 *
 * - Write confinement for bound paths: proot has no read-only bind, so a
 *   bound $PREFIX (the tools) is writable, and the project bind is the
 *   only writable root that matters.
 * - Network filtering: proot shares the host network stack; `connect()`
 *   passes through untouched (only `-p` port remapping exists).
 * - Process isolation: ptrace is advisory, and the guest runs as the
 *   same uid. A determined command can escape what proot hides.
 *
 * The policy layer (heuristics + prompts) still gates out-of-project
 * writes; proot adds the one thing heuristics cannot do: make denied
 * paths unreadable even for a command that slips past. See
 * docs/sandbox.md#termux.
 */

import { spawnSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { expandHome } from "./resolve.ts";
import type { SandboxProfile } from "./schema.ts";

/** Is `proot` on PATH and runnable? */
export function prootAvailable(run: () => { status: number | null; error?: unknown } = () => spawnSync("proot", ["--version"], { stdio: "ignore" })): boolean {
  try {
    return run().status === 0;
  } catch {
    return false;
  }
}

/** The empty binds that hide denied paths: one empty dir, one empty file. */
export interface ProotHideSet {
  dir: string;
  file: string;
}

export interface ProotBindOptions {
  /** The guest rootfs directory (created 0555 by the caller). */
  rootfs: string;
  /** Hide targets for denyRead entries. */
  hide: ProotHideSet;
  /** The session scratch dir (bound, writable, TMPDIR for the command). */
  tmpdir?: string;
  /** Directories that stay writable (e.g. the session scratch dir). */
  keepWritable?: string[];
  /** Host platform; system binds are Android-specific, skipped elsewhere. */
  platform?: string;
  env?: NodeJS.ProcessEnv;
  /** Test seam: path existence. */
  exists?: (p: string) => boolean;
  /** Test seam: is the path a directory. */
  isDir?: (p: string) => boolean;
}

function resolvePath(p: string, cwd: string): string {
  return path.resolve(cwd, expandHome(p));
}

/**
 * The `-b host:guest` pairs for one command, in bind order - later binds
 * win over earlier ones, so denyRead hides come after the writable binds
 * and allowRead carve-outs come last. System binds come first: the
 * Android dynamic linker, libraries and /etc the guest programs need.
 */
export function buildProotBinds(profile: SandboxProfile, cwd: string, opts: ProotBindOptions): string[] {
  const exists = opts.exists ?? existsSync;
  const env = opts.env ?? process.env;
  const binds: string[] = [];
  const bind = (host: string): void => {
    if (exists(host) && !binds.includes(`${host}:${host}`)) binds.push(`${host}:${host}`);
  };
  const prefix = env.PREFIX ?? path.join(os.homedir(), "usr");
  if (opts.platform === "android" || opts.platform === undefined) {
    bind(prefix);
    bind("/system/bin");
    bind("/system/lib64");
    bind("/system/lib");
    bind("/apex");
    bind("/linkerconfig");
  }
  bind("/etc");
  bind("/dev");
  bind("/proc");
  bind("/sys");
  // Writable: the project itself, the profile's write grants, the scratch
  // dir and anything the caller keeps writable (TMPDIR lives there).
  bind(cwd);
  for (const p of profile.allowWrite ?? []) bind(resolvePath(p, cwd));
  for (const p of opts.keepWritable ?? []) bind(resolvePath(p, cwd));
  if (opts.tmpdir) bind(resolvePath(opts.tmpdir, cwd));
  // denyRead: hide behind an empty bind so the path reads as absent.
  // Writes aimed at it land in the hide set, never at the real path.
  // A file hide also masks its parent's other entries in proot's readdir
  // (a known wart); directories hide cleanly.
  const isDir = opts.isDir ?? ((p: string) => { try { return statSync(p).isDirectory(); } catch { return false; } });
  for (const p of profile.denyRead ?? []) {
    const resolved = resolvePath(p, cwd);
    if (!exists(resolved)) continue;
    binds.push(`${isDir(resolved) ? opts.hide.dir : opts.hide.file}:${resolved}`);
  }
  // allowRead carve-outs last: they re-open what a denyRead hid.
  for (const p of profile.allowRead ?? []) bind(resolvePath(p, cwd));
  return binds;
}

/**
 * The full `proot` argv for one command: `--kill-on-exit` so a stopped
 * shell takes its tracees with it, the guest rootfs, the binds, `-w`
 * into the project, then `bash -c <command>` - argv, not a quoted
 * string, so the command text never crosses a quoting pass.
 */
export function buildProotArgv(profile: SandboxProfile, cwd: string, command: string, opts: ProotBindOptions): string[] {
  return ["--kill-on-exit", "-r", opts.rootfs, ...buildProotBinds(profile, cwd, opts).flatMap((b) => ["-b", b]), "-w", cwd, "bash", "-c", command];
}
