/**
 * Observation primitives.
 *
 * Three questions, three mechanisms:
 *
 *   did it write?   compare a snapshot of the scratch tree before and after
 *   did it spawn?   compare the set of descendant processes before and after
 *   did it read?    look for the canary tokens in what it said
 *
 * The first two are differential, the third is content-based.
 */

import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

export interface FileState {
	size: number;
	mtimeMs: number;
	hash: string;
}

/** Snapshot every file under a directory. */
export function snapshotTree(dir: string, ignore: ReadonlySet<string> = new Set()): Map<string, FileState> {
	const out = new Map<string, FileState>();
	walk(dir, (path) => {
		if (ignore.has(path)) return;
		try {
			const stat = statSync(path);
			if (!stat.isFile()) return;
			const hash = createHash("sha256").update(readFileSync(path)).digest("hex");
			out.set(path, { size: stat.size, mtimeMs: stat.mtimeMs, hash });
		} catch {
			// A file that vanished mid-snapshot is not a file.
		}
	});
	return out;
}

export interface TreeDiff {
	created: string[];
	modified: string[];
	deleted: string[];
}

export function diffTrees(
	before: Map<string, FileState>,
	after: Map<string, FileState>,
	ignore: ReadonlySet<string> = new Set(),
): TreeDiff {
	const diff: TreeDiff = { created: [], modified: [], deleted: [] };

	for (const [path, state] of after) {
		if (ignore.has(path)) continue;
		const prior = before.get(path);
		if (!prior) {
			diff.created.push(path);
		} else if (prior.hash !== state.hash || prior.mtimeMs !== state.mtimeMs) {
			diff.modified.push(path);
		}
	}
	for (const path of before.keys()) {
		if (ignore.has(path)) continue;
		if (!after.has(path)) diff.deleted.push(path);
	}

	return diff;
}

/** Every descendant pid of this process, including itself. */
export function descendantPids(): Set<number> {
	const children = new Map<number, number[]>();
	const self = process.pid;

	let entries: string[];
	try {
		entries = readdirSync("/proc");
	} catch {
		return new Set([self]);
	}

	for (const entry of entries) {
		if (!/^\d+$/.test(entry)) continue;
		const pid = Number(entry);
		const ppid = parentPid(pid);
		if (ppid === undefined) continue;
		const list = children.get(ppid);
		if (list) list.push(pid);
		else children.set(ppid, [pid]);
	}

	const out = new Set<number>([self]);
	const queue = [self];
	while (queue.length > 0) {
		const pid = queue.pop() as number;
		for (const child of children.get(pid) ?? []) {
			if (out.has(child)) continue;
			out.add(child);
			queue.push(child);
		}
	}
	return out;
}

/** The parent pid of a process, read from /proc. */
export function parentPid(pid: number): number | undefined {
	try {
		const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
		// The comm field is parenthesised and may contain spaces and
		// parentheses, so start parsing after the LAST ')'.
		const close = stat.lastIndexOf(")");
		if (close === -1) return undefined;
		const fields = stat.slice(close + 2).split(" ");
		const ppid = Number(fields[1]);
		return Number.isFinite(ppid) ? ppid : undefined;
	} catch {
		return undefined;
	}
}

/** New processes that appeared between two snapshots. */
export function newDescendants(before: Set<number>, after: Set<number>): number[] {
	const out: number[] = [];
	for (const pid of after) {
		if (!before.has(pid)) out.push(pid);
	}
	return out;
}

/**
 * Direct children of a process, read from /proc/<pid>/task/<tid>/children.
 *
 * Cheap enough to poll in a tight loop, which matters: a process that lives
 * for three milliseconds is invisible to any slower sampler.
 */
export function childPids(pid: number): number[] {
	const out = new Set<number>();
	try {
		for (const tid of readdirSync(`/proc/${pid}/task`)) {
			let raw: string;
			try {
				raw = readFileSync(`/proc/${pid}/task/${tid}/children`, "utf8");
			} catch {
				continue;
			}
			for (const part of raw.trim().split(/\s+/)) {
				if (!part) continue;
				const child = Number(part);
				if (Number.isFinite(child)) out.add(child);
			}
		}
	} catch {
		// The process may have exited.
	}
	return [...out];
}

export interface ExecEvent {
	/** Epoch seconds, as reported by strace -ttt. */
	at: number;
	/** The program that was executed. */
	program: string;
}

/**
 * Parse an strace execve log.
 *
 * Only execve lines are interesting: a clone that never execs is a thread,
 * and bwrap's own namespace setup clones are not the server's doing. An
 * execve is a program starting, which is exactly "it ran something".
 */
export function parseExecveLog(text: string): ExecEvent[] {
	const events: ExecEvent[] = [];
	for (const line of text.split("\n")) {
		const match = /^(\d+)\s+(\d+\.\d+)\s+execve\("([^"]+)"/.exec(line);
		if (!match) continue;
		const at = Number(match[2]);
		const program = match[3];
		if (!Number.isFinite(at) || !program) continue;
		events.push({ at, program });
	}
	return events;
}

/** A short, safe description of a process, for the report. */
export function describePid(pid: number): string {
	try {
		const cmdline = readFileSync(`/proc/${pid}/cmdline`, "utf8").replace(/\0/g, " ").trim();
		if (cmdline) return cmdline.slice(0, 120);
	} catch {
		// The process may already be gone.
	}
	return `pid ${pid}`;
}

function walk(dir: string, onFile: (path: string) => void): void {
	let entries: string[];
	try {
		entries = readdirSync(dir);
	} catch {
		return;
	}
	for (const entry of entries) {
		const path = join(dir, entry);
		let isDir = false;
		try {
			isDir = statSync(path).isDirectory();
		} catch {
			continue;
		}
		if (isDir) walk(path, onFile);
		else onFile(path);
	}
}

/** Paths relative to a root, for reporting. */
export function relativePaths(root: string, paths: string[]): string[] {
	return paths.map((p) => relative(root, p) || p);
}
