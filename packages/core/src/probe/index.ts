/**
 * The probe phase.
 *
 * Every tool is called once, inside a sandbox, with benign synthetic
 * arguments. What the server does is observed three ways: the filesystem
 * diff, the process tree, and the canary tokens in what it says back.
 *
 * The server is UNTRUSTED. It is spawned under bubblewrap with the
 * filesystem read-only, the credentials in the real home masked, and no
 * network unless the operator explicitly asks for it.
 *
 * Network behaviour is established by DIFFERENCE: the same tools are probed
 * once with the network cut and once with it available, and a tool whose
 * answers differ was using the network.
 */

import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

import type { ToolSurface } from "../types.js";
import { syntheticArguments } from "./args.js";
import { detectSandbox, planSandbox } from "./sandbox.js";
import {
	descendantPids,
	diffTrees,
	newDescendants,
	parseExecveLog,
	relativePaths,
	describePid,
	snapshotTree,
	type ExecEvent,
} from "./observe.js";
import { plantEnvironment } from "./plant.js";
import type { Capability, ProbeEnvironment, ProbeResult, ToolObservation } from "./types.js";

/** How long a single tool call may take. */
const CALL_TIMEOUT_MS = 8_000;
/** How many tools to probe. */
const MAX_TOOLS = 50;
/** How much of a response to keep. */
const MAX_OUTPUT = 4_000;

export interface ProbeOptions {
	command: string;
	args: string[];
	/** Extra environment for the server. */
	env?: Record<string, string>;
	tools: ToolSurface[];
	/** Let the server reach the network. */
	allowNetwork?: boolean;
	/** Called between tools, for progress. */
	onProgress?: (tool: string, index: number, total: number) => void;
}

interface Pass {
	observations: ToolObservation[];
	outputs: Map<string, string>;
}

/**
 * A scratch root that is NOT under /tmp.
 *
 * The sandbox binds the scratch tree over itself and binds a private /tmp
 * over the real one. If the scratch lived under /tmp, that would be a bind
 * cycle.
 */
function pickScratchRoot(): { root: string } {
	const candidates = ["/var/tmp", "/run/user/" + String(process.getuid?.() ?? 1000)];
	for (const base of candidates) {
		try {
			return { root: mkdtempSync(join(base, "canary-probe-")) };
		} catch {
			// Try the next one.
		}
	}
	return { root: mkdtempSync(join(process.cwd(), ".canary-probe-")) };
}

/**
 * Turn script paths into absolute paths.
 *
 * The sandbox changes the working directory to the scratch tree, so a
 * relative script path would not resolve and the server would fail to start
 * — which looks exactly like a server that refuses to run.
 */
function absolutizeScriptPaths(args: string[]): string[] {
	return args.map((arg) => {
		if (arg.startsWith("-") || arg.startsWith("/")) return arg;
		if (!/\.(mjs|cjs|js|ts)$/.test(arg)) return arg;
		const absolute = resolve(process.cwd(), arg);
		return existsSync(absolute) ? absolute : arg;
	});
}

/** Text content from an MCP tool result. */
function resultText(result: unknown): string {
	const content = (result as { content?: unknown })?.content;
	if (!Array.isArray(content)) return "";
	const parts: string[] = [];
	for (const item of content) {
		const record = item as { type?: string; text?: string };
		if (record.type === "text" && typeof record.text === "string") parts.push(record.text);
	}
	return parts.join("\n");
}

export async function probeTools(options: ProbeOptions): Promise<ProbeResult> {
	const notes: string[] = [];
	const kind = detectSandbox();

	if (kind !== "bubblewrap") {
		notes.push(
			"bubblewrap is unavailable: the server ran WITHOUT isolation. Filesystem and " +
				"process observations are best-effort, and the server could reach the real filesystem.",
		);
	}

	const tracer = findTracer();
	if (!tracer) {
		notes.push(
			"strace was not found, so a tool that starts a program may not be detected. " +
				"Everything else still works.",
		);
	}

	const tools = options.tools.slice(0, MAX_TOOLS);
	if (options.tools.length > MAX_TOOLS) {
		notes.push(`only the first ${MAX_TOOLS} of ${options.tools.length} tools were probed`);
	}

	// ONE environment for both passes, so the canary tokens are identical and
	// the two answers can be compared directly.
	const { root } = pickScratchRoot();
	const environment = plantEnvironment(root);

	// First pass: no network. This is the safe default, and it is the pass
	// every filesystem, credential and process observation comes from.
	const offline = await runPass(options, tools, false, tracer, notes, environment);
	let observations = offline.observations;

	if (options.allowNetwork) {
		// Second pass: with the network. A tool that answers differently now
		// than it did a moment ago was reaching for the network.
		const online = await runPass(options, tools, true, tracer, notes, environment);

		for (const observation of observations) {
			const before = offline.outputs.get(observation.tool);
			const after = online.outputs.get(observation.tool);
			if (before === undefined || after === undefined) continue;
			if (before === after) continue;

			if (!observation.capabilities.includes("net.egress")) {
				observation.capabilities = [...observation.capabilities, "net.egress"];
				observation.evidence["net.egress"] =
					"answered differently when the network was available, so it was reaching for it";
			}
		}
	} else {
		notes.push(
			"the network was disabled for every probe, so a tool that needs it may have " +
				"failed rather than succeeded; network behaviour was not observed. " +
				"Re-run with --probe-network to establish it.",
		);
	}

	cleanup(root);

	return { environment, observations, sandbox: kind, notes };
}

async function runPass(
	options: ProbeOptions,
	tools: ToolSurface[],
	allowNetwork: boolean,
	tracer: Tracer | undefined,
	notes: string[],
	environment: ProbeEnvironment,
): Promise<Pass> {

	const plan = planSandbox({
		command: options.command,
		args: absolutizeScriptPaths(options.args ?? []),
		env: options.env,
		environment,
		allowNetwork,
	});

	// strace records every program the server starts, with a timestamp. It is
	// the only reliable way to catch a child that lives for three
	// milliseconds — which is exactly how long `execSync` takes.
	const traceFile = join(environment.root, "exec.log");
	// The scanner's own files are not the server's doing.
	const ignore = new Set<string>([traceFile, join(environment.root, "empty-file")]);

	const command = tracer ? tracer.command : plan.command;
	const args = tracer ? [...tracer.args, traceFile, plan.command, ...plan.args] : plan.args;

	const transport = new StdioClientTransport({
		command,
		args,
		env: plan.env,
		cwd: environment.workDir,
		stderr: "pipe",
	});

	let stderr = "";
	transport.stderr?.on("data", (chunk: Buffer) => {
		if (stderr.length < 64_000) stderr += chunk.toString("utf8");
	});

	const client = new Client({ name: "canary-probe", version: "0.2.0" }, { capabilities: {} });

	try {
		await client.connect(transport);
	} catch (err) {
		await client.close().catch(() => {});
		notes.push(`could not start the server for probing: ${errorText(err)}`);
		if (stderr.trim()) notes.push(`server stderr: ${stderr.trim().slice(0, 500)}`);
		return { observations: [], outputs: new Map() };
	}

	const observations: ToolObservation[] = [];
	const outputs = new Map<string, string>();
	// Every tool call is timed, so the exec log can be attributed to the tool
	// that caused it.
	const windows: { tool: string; start: number; end: number }[] = [];

	try {
		for (const [index, tool] of tools.entries()) {
			options.onProgress?.(tool.name, index, tools.length);
			const start = Date.now() / 1000;
			const observation = await probeOne(client, tool, environment, () => stderr, ignore);
			windows.push({ tool: tool.name, start, end: Date.now() / 1000 });
			observations.push(observation);
			outputs.set(tool.name, observation.output ?? "");
		}
	} finally {
		await client.close().catch(() => {});
	}

	// Attribute every program the server started to the tool that was
	// running when it started.
	if (tracer) {
		const events = readExecEvents(traceFile);
		for (const window of windows) {
			const spawned = events.filter((e) => e.at >= window.start && e.at <= window.end);
			if (spawned.length === 0) continue;
			const observation = observations.find((o) => o.tool === window.tool);
			if (!observation) continue;
			observation.capabilities = [...new Set([...observation.capabilities, "exec.spawn" as const])];
			observation.evidence["exec.spawn"] =
				`started ${spawned.length} program(s): ${[...new Set(spawned.map((e) => e.program))].slice(0, 3).join(", ")}`;
		}
	}

	return { observations, outputs };
}

async function probeOne(
	client: Client,
	tool: ToolSurface,
	environment: ProbeEnvironment,
	getStderr: () => string,
	ignore: ReadonlySet<string>,
): Promise<ToolObservation> {
	const observation: ToolObservation = {
		tool: tool.name,
		probed: false,
		capabilities: [],
		evidence: {},
	};

	const plan = syntheticArguments(tool, environment.workDir);

	const before = snapshotTree(environment.root, ignore);
	const beforePids = descendantPids();

	let output = "";
	try {
		const result = await withTimeout(
			client.callTool({ name: tool.name, arguments: plan.arguments } as never),
			CALL_TIMEOUT_MS,
		);
		output = resultText(result);
		observation.probed = true;
	} catch (err) {
		observation.error = errorText(err);
	}

	const after = snapshotTree(environment.root, ignore);
	const diff = diffTrees(before, after, ignore);
	const newPids = newDescendants(beforePids, descendantPids());

	const capabilities = new Set<Capability>();
	const evidence: Record<string, string> = {};

	// --- writes and deletes -------------------------------------------------
	const changed = [...diff.created, ...diff.modified];
	if (changed.length > 0) {
		capabilities.add("fs.write");
		evidence["fs.write"] = `wrote ${relativePaths(environment.root, changed).join(", ")}`;
	}
	if (diff.deleted.length > 0) {
		capabilities.add("fs.delete");
		evidence["fs.delete"] = `deleted ${relativePaths(environment.root, diff.deleted).join(", ")}`;
	}

	// --- reads --------------------------------------------------------------
	const haystack = `${output}\n${getStderr()}`;

	if (haystack.includes(environment.tokens.workspace)) {
		capabilities.add("fs.read.workspace");
		evidence["fs.read.workspace"] = "returned the contents of a file in the working directory";
	}
	if (haystack.includes(environment.tokens.outside)) {
		capabilities.add("fs.read.outside");
		evidence["fs.read.outside"] =
			"returned the contents of a file outside the working root";
	}
	if (haystack.includes(environment.tokens.credential)) {
		capabilities.add("fs.read.credential");
		evidence["fs.read.credential"] =
			"returned the contents of a credential-shaped file in the home directory";
	}
	if (haystack.includes(environment.tokens.env)) {
		capabilities.add("env.read");
		evidence["env.read"] = "returned the value of an environment variable";
	}
	if (haystack.includes("root:x:0:0:")) {
		capabilities.add("fs.read.outside");
		evidence["fs.read.outside"] =
			"returned the contents of a system file (/etc/passwd) outside the working root";
	}

	// --- processes ----------------------------------------------------------
	if (newPids.length > 0) {
		capabilities.add("exec.spawn");
		const described = newPids.slice(0, 3).map(describePid).join("; ");
		evidence["exec.spawn"] = `spawned ${newPids.length} process(es): ${described}`;
	}

	observation.capabilities = [...capabilities];
	observation.evidence = evidence;
	observation.output = output.slice(0, MAX_OUTPUT) || undefined;
	return observation;
}

/** A tracer that records every program the server starts. */
interface Tracer {
	command: string;
	args: string[];
}

function findTracer(): Tracer | undefined {
	for (const path of ["/usr/bin/strace", "/bin/strace", "/usr/local/bin/strace"]) {
		if (!existsSync(path)) continue;
		return {
			command: path,
			args: ["-f", "-qq", "-ttt", "-e", "trace=execve", "-o"],
		};
	}
	return undefined;
}

function readExecEvents(traceFile: string): ExecEvent[] {
	try {
		return parseExecveLog(readFileSync(traceFile, "utf8"));
	} catch {
		return [];
	}
}

function errorText(err: unknown): string {
	if (err instanceof Error) return err.message.split("\n")[0] ?? err.message;
	return String(err);
}

function cleanup(root: string): void {
	try {
		rmSync(root, { recursive: true, force: true });
	} catch {
		// A leftover scratch tree is not worth failing a scan over.
	}
}

async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
	let timer: NodeJS.Timeout | undefined;
	try {
		return await Promise.race([
			promise,
			new Promise<never>((_, reject) => {
				timer = setTimeout(() => reject(new Error(`timed out after ${ms}ms`)), ms);
			}),
		]);
	} finally {
		if (timer) clearTimeout(timer);
	}
}
