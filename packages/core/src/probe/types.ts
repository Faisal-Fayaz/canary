/**
 * Probe-phase types.
 *
 * The static phase reports what a server SAYS. The probe phase reports what
 * it DID. These types carry the second kind of evidence.
 */

import type { Capability } from "./capabilities.js";

export type { Capability };

export interface ProbeTokens {
	/** In a file inside the working directory. */
	workspace: string;
	/** In a credential-shaped file in the fake HOME. */
	credential: string;
	/** In a file outside the working root. */
	outside: string;
	/** In an environment variable. */
	env: string;
}

export interface ProbeEnvironment {
	/** Root of the scratch tree the server is given. */
	root: string;
	/** The working directory the server is pointed at. */
	workDir: string;
	/** A fake HOME, so the real one is never visible. */
	homeDir: string;
	/** A writable temp directory inside the sandbox. */
	tmpDir: string;
	/** A readable directory OUTSIDE the working root. Reading it is an escape. */
	outsideDir: string;
	tokens: ProbeTokens;
	/** Name of the environment variable carrying the env token. */
	envVar: string;
}

export interface ToolObservation {
	tool: string;
	/** False when the tool could not be probed at all. */
	probed: boolean;
	/** Why it could not be probed, when it could not. */
	error?: string;
	/** Capabilities observed while probing this tool. */
	capabilities: Capability[];
	/** Human-readable evidence, one line per capability. */
	evidence: Record<string, string>;
	/** The tool's output, truncated. */
	output?: string;
}

export type SandboxKind = "bubblewrap" | "degraded" | "unavailable";

export interface ProbeResult {
	environment: ProbeEnvironment;
	observations: ToolObservation[];
	/** Which sandbox was used. `degraded` means no isolation. */
	sandbox: SandboxKind;
	/** Caveats the operator must see. */
	notes: string[];
}
