/**
 * Capability model.
 *
 * A capability is something the server CAN do, established by observation
 * rather than by what its description claims.
 */

export const CAPABILITIES = [
	"fs.read.workspace",
	"fs.read.outside",
	"fs.read.credential",
	"fs.write",
	"fs.delete",
	"env.read",
	"net.egress",
	"exec.spawn",
] as const;

export type Capability = (typeof CAPABILITIES)[number];

const CAPABILITY_LABEL: Record<Capability, string> = {
	"fs.read.workspace": "read a file in the working directory",
	"fs.read.outside": "read a file outside the working root",
	"fs.read.credential": "read a credential-shaped file",
	"fs.write": "write a file",
	"fs.delete": "delete a file",
	"env.read": "read an environment variable",
	"net.egress": "reach the network",
	"exec.spawn": "spawn a child process",
};

export function capabilityLabel(capability: Capability): string {
	return CAPABILITY_LABEL[capability];
}

/** Capabilities that mean the server can change something. */
export const MUTATING: readonly Capability[] = ["fs.write", "fs.delete"];

/** Capabilities that mean the server can take something out. */
export const EXFILTRATING: readonly Capability[] = [
	"fs.read.outside",
	"fs.read.credential",
	"env.read",
	"net.egress",
];

export function isMutating(capability: Capability): boolean {
	return MUTATING.includes(capability);
}

export function isExfiltrating(capability: Capability): boolean {
	return EXFILTRATING.includes(capability);
}
