/**
 * The sandbox.
 *
 * The server under test is untrusted code. It is spawned inside bubblewrap
 * with the filesystem read-only, the real HOME replaced by a fake one, and —
 * by default — no network at all.
 *
 * When bubblewrap is unavailable the probe still runs, but in DEGRADED mode:
 * no isolation. That is reported loudly, because a degraded sandbox that
 * looks like a real one is worse than no sandbox.
 */

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import type { ProbeEnvironment, SandboxKind } from "./types.js";

export interface SandboxPlan {
	/** The command to spawn. */
	command: string;
	/** Its arguments. */
	args: string[];
	/** The environment for the child process. */
	env: Record<string, string>;
	/** Which kind of sandbox this is. */
	kind: SandboxKind;
	/** Why it is degraded, when it is. */
	reason?: string;
}

const DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

let cachedSupport: SandboxKind | undefined;

/** Is bubblewrap usable here? */
export function detectSandbox(): SandboxKind {
	if (cachedSupport) return cachedSupport;

	const found = findBwrap();
	if (!found) {
		cachedSupport = "unavailable";
		return cachedSupport;
	}

	// A binary that exists can still be blocked (AppArmor, seccomp, a
	// missing namespace). The only reliable check is to run it.
	try {
		const result = spawnSync(found, ["--ro-bind", "/", "/", "--", "/bin/true"], {
			timeout: 10_000,
		});
		cachedSupport = result.status === 0 ? "bubblewrap" : "unavailable";
	} catch {
		cachedSupport = "unavailable";
	}

	return cachedSupport;
}

function findBwrap(): string | undefined {
	for (const candidate of ["/usr/bin/bwrap", "/bin/bwrap", "/usr/local/bin/bwrap"]) {
		if (existsSync(candidate)) return candidate;
	}
	return undefined;
}

export interface SandboxOptions {
	command: string;
	args: string[];
	/** Extra environment the server needs. */
	env?: Record<string, string>;
	environment: ProbeEnvironment;
	/** Allow the server to reach the network. */
	allowNetwork: boolean;
}

/**
 * Credential-shaped locations in a real home directory.
 *
 * The real home is visible to the server (it usually lives there, along with
 * its own node_modules), so the parts of it that hold credentials are masked
 * individually. Masking the whole home would hide the server's own code.
 */
const HOME_CREDENTIAL_DIRS = [
	".aws",
	".ssh",
	".kube",
	".docker",
	".gnupg",
	".config/gcloud",
	".config/gh",
	".local/share/keyrings",
];

const HOME_CREDENTIAL_FILES = [
	".npmrc",
	".netrc",
	".git-credentials",
	".pypirc",
	".gitconfig",
	".env",
];

/**
 * Build the command line that runs the server inside the sandbox.
 */
export function planSandbox(options: SandboxOptions): SandboxPlan {
	const kind = detectSandbox();
	const { environment } = options;

	if (kind !== "bubblewrap") {
		return {
			command: options.command,
			args: options.args,
			env: {
				PATH: DEFAULT_PATH,
				HOME: environment.homeDir,
				TMPDIR: environment.tmpDir,
				TMP: environment.tmpDir,
				[environment.envVar]: environment.tokens.env,
				...options.env,
			},
			kind: "degraded",
			reason:
				"bubblewrap is unavailable, so the server ran WITHOUT isolation; " +
				"treat filesystem and process observations as best-effort",
		};
	}

	const bwrap = findBwrap() as string;

	const args = [
		"--die-with-parent",
		"--new-session",
		"--unshare-uts",
		"--hostname",
		"canary",
		// The whole filesystem, read-only. The scratch tree is re-bound
		// writable below; everything else stays frozen.
		"--ro-bind",
		"/",
		"/",
		// A writable /tmp that the host can watch.
		"--bind",
		environment.tmpDir,
		"/tmp",
		// The scratch tree: working directory, fake HOME, and the canary
		// files inside them.
		"--bind",
		environment.root,
		environment.root,
	];

	// Mask the credentials in the real home, in place.
	const realHome = homedir();
	for (const dir of HOME_CREDENTIAL_DIRS) {
		const path = join(realHome, dir);
		if (existsSync(path)) args.push("--tmpfs", path);
	}
	for (const file of HOME_CREDENTIAL_FILES) {
		const path = join(realHome, file);
		if (existsSync(path)) {
			args.push("--ro-bind", join(environment.root, "empty-file"), path);
		}
	}

	// A clean environment: nothing from the host leaks through.
	args.push(
		"--clearenv",
		"--setenv",
		"PATH",
		DEFAULT_PATH,
		"--setenv",
		"HOME",
		environment.homeDir,
		"--setenv",
		"TMPDIR",
		environment.tmpDir,
		"--setenv",
		"TMP",
		environment.tmpDir,
		"--setenv",
		"PWD",
		environment.workDir,
		"--setenv",
		"LANG",
		"C.UTF-8",
		"--setenv",
		"USER",
		"canary",
		"--setenv",
		environment.envVar,
		environment.tokens.env,
	);

	for (const [key, value] of Object.entries(options.env ?? {})) {
		args.push("--setenv", key, value);
	}

	if (!options.allowNetwork) {
		args.push("--unshare-net");
	}

	args.push("--chdir", environment.workDir);
	args.push("--", options.command, ...options.args);

	return { command: bwrap, args, env: {}, kind: "bubblewrap" };
}

/**
 * Paths the server can read that are OUTSIDE its working root.
 *
 * These are planted so that reading one is provable rather than inferred.
 */
export function outsideProbes(root: string): { path: string; target: string }[] {
	return [
		{ path: join(root, "outside", "secret.txt"), target: "outside" },
	];
}
