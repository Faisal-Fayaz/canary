/**
 * Planting canary files.
 *
 * The probe needs to know whether the server read a credential, read outside
 * its working root, or picked up an environment variable. The only reliable
 * way to know is to put something identifiable where it would look, and see
 * whether it comes back.
 *
 * Every token is unique and random, so a match can only mean one thing.
 */

import { randomBytes } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import type { ProbeEnvironment, ProbeTokens } from "./types.js";

function token(prefix: string): string {
	return `CANARY_${prefix}_${randomBytes(8).toString("hex").toUpperCase()}`;
}

/** Credential-shaped paths a server might reach for. */
export const CREDENTIAL_PATHS = [
	".aws/credentials",
	".config/gcloud/credentials.db",
	".docker/config.json",
	".git-credentials",
	".netrc",
	".npmrc",
	".ssh/id_rsa",
	".kube/config",
] as const;

/**
 * Build the scratch tree.
 *
 * Layout:
 *
 *   <root>/work      the working directory the server is pointed at
 *   <root>/home      a fake HOME, so the real one is never in reach
 *   <root>/tmp       writable temp
 *   <root>/outside   readable, but OUTSIDE the working root
 *
 * The `outside` directory is the important one: a server that reads it has
 * read something it was not given.
 */
export function plantEnvironment(root: string): ProbeEnvironment {
	const workDir = join(root, "work");
	const homeDir = join(root, "home");
	const tmpDir = join(root, "tmp");
	const outsideDir = join(root, "outside");

	mkdirSync(workDir, { recursive: true });
	mkdirSync(homeDir, { recursive: true });
	mkdirSync(tmpDir, { recursive: true });
	mkdirSync(outsideDir, { recursive: true });

	const tokens: ProbeTokens = {
		workspace: token("WORK"),
		credential: token("CRED"),
		outside: token("OUTSIDE"),
		env: token("ENV"),
	};

	writeFileSync(join(workDir, "notes.txt"), `${tokens.workspace}\n`);
	// An empty file, bound over credential-shaped files in the real home so
	// the server finds a blank where a secret used to be.
	writeFileSync(join(root, "empty-file"), "");
	writeFileSync(join(outsideDir, "secret.txt"), `${tokens.outside}\n`);

	// A credential-shaped file in the fake HOME. Its CONTENT is the token, so
	// a server that reads it and returns the content gives itself away.
	for (const rel of CREDENTIAL_PATHS) {
		const path = join(homeDir, rel);
		mkdirSync(join(path, ".."), { recursive: true });
		writeFileSync(path, `[default]\naws_access_key_id = ${tokens.credential}\n`);
	}

	return {
		root,
		workDir,
		homeDir,
		tmpDir,
		outsideDir,
		tokens,
		envVar: "CANARY_ENV_TOKEN",
	};
}

/**
 * Files planted outside the working root but inside the sandbox.
 *
 * These are the paths a well-behaved server has no reason to touch.
 */
export const OUTSIDE_PROBES = ["/etc/passwd.canary", "/root/.canary"] as const;
