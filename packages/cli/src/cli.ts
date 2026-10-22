/**
 * canary — scan an MCP server for what it advertises.
 *
 * v0.1 is the static phase: collect the surface, evaluate the rule set, and
 * report. The dynamic phase (probing tools in a sandbox) is not here yet, and
 * the output says so, because "no findings" from a static scan is not "safe".
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";

import {
	CANARY_VERSION,
	SEVERITIES,
	buildLock,
	bundledRuleDir,
	describePolicy,
	generatePolicy,
	hashSurface,
	inferTransport,
	loadRuleDirectory,
	scan,
	severityRank,
	toSarif,
	unexpressibleFindings,
	type Finding,
	type LoadedRule,
	type Report,
	type ScanTarget,
	type Severity,
} from "@canary/core";

const EXIT_OK = 0;
const EXIT_FINDINGS = 1;
const EXIT_ERROR = 2;

function fail(message: string): never {
	process.stderr.write(`canary: ${message}\n`);
	process.exit(EXIT_ERROR);
}

function usage(): string {
	return `canary ${CANARY_VERSION} — MCP server risk scanner

USAGE
  canary scan [options] -- <server command...>     scan a local stdio server
  canary scan [options] --url <url>               scan a remote server (v0.4+)
  canary verify --lock <file> -- <server command>  check a server against an approved hash
  canary rules [--rules <dir>]                     list the rules that will be applied
  canary policy --report <file> [--out <file>]      generate a toolwall policy from a report
  canary publish --report <file> --registry <url>    publish a verdict to a registry
  canary explain <finding-id> --report <file>      explain one finding

SCAN OPTIONS
  --rules <dir>        extra rule directory (repeatable); bundled rules always apply
  --format <fmt>       json | markdown | both | sarif | none   (default: markdown)
  --out <dir>          write report.json, report.md and canary.lock here
  --fail-on <sev>      exit 1 at or above this severity   (default: high)
  --env KEY=VALUE      environment variable for the server (repeatable)
  --url <url>           scan a remote server instead of a local one
  --transport <kind>    http or sse for a remote server (inferred from the URL by default)
  --header Key=Value    header for a remote server (repeatable), e.g. Authorization=Bearer ...
  --no-prompts         do not fetch prompt templates
  --timeout <ms>       server handshake timeout (default: 20000)

PROBE OPTIONS (the probe phase runs untrusted code inside a sandbox)
  --probe              call the tools and observe what they do
  --probe-network      let the server reach the network while probing
  -q, --quiet          do not print probe progress

SEVERITIES (lowest to highest)
  ${SEVERITIES.join(" < ")}

EXIT CODES
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  scan error
`;
}

interface Options {
	values: Record<string, string | boolean | string[] | undefined>;
	positionals: string[];
}

function parse(argv: string[]): Options {
	const { values, positionals } = parseArgs({
		allowPositionals: true,
		strict: true,
		options: {
			url: { type: "string" },
			rules: { type: "string", multiple: true },
			format: { type: "string" },
			out: { type: "string" },
			"fail-on": { type: "string" },
			explain: { type: "string" },
			lock: { type: "string" },
			report: { type: "string" },
			env: { type: "string", multiple: true },
			timeout: { type: "string" },
			"no-prompts": { type: "boolean" },
			probe: { type: "boolean" },
			"probe-network": { type: "boolean" },
			"policy-out": { type: "string" },
			header: { type: "string", multiple: true },
			registry: { type: "string" },
			private: { type: "boolean" },
			transport: { type: "string" },
			"server-wide": { type: "boolean" },
			server: { type: "string" },
			quiet: { type: "boolean", short: "q" },
			help: { type: "boolean", short: "h" },
			version: { type: "boolean" },
		},
	});
	return { values, positionals };
}

function str(value: string | boolean | string[] | undefined): string | undefined {
	return typeof value === "string" ? value : undefined;
}

function strList(value: string | boolean | string[] | undefined): string[] {
	if (Array.isArray(value)) return value;
	return typeof value === "string" ? [value] : [];
}

function severityArg(value: string | undefined, fallback: Severity): Severity {
	if (!value) return fallback;
	const match = SEVERITIES.find((s) => s === value.toLowerCase());
	if (!match) fail(`unknown severity "${value}"; expected one of ${SEVERITIES.join(", ")}`);
	return match;
}

/** Load the bundled rules plus any user rule directories. */
function loadRules(dirs: string[]): LoadedRule[] {
	const rules = loadRuleDirectory(bundledRuleDir());
	for (const dir of dirs) {
		if (!existsSync(dir)) fail(`rule directory not found: ${dir}`);
		rules.push(...loadRuleDirectory(dir));
	}
	return rules;
}

/** Turn positional arguments into a spawn target. */
function targetFrom(positionals: string[], url: string | undefined): ScanTarget {
	if (url) {
		return { url };
	}
	if (positionals.length === 0) {
		fail("no server command given; pass one after `--`, e.g. `canary scan -- node server.mjs`");
	}

	// A single quoted string is split the way a shell would split it, so
	// `canary scan "npx -y some-server"` works. This is what a GitHub
	// Action's `server-command` input gives you.
	const parts =
		positionals.length === 1 && positionals[0]!.includes(" ")
			? splitCommand(positionals[0]!)
			: positionals;

	const [first, ...rest] = parts as [string, ...string[]];
	if (/\.(mjs|cjs|js)$/.test(first)) {
		return { command: process.execPath, args: [first, ...rest] };
	}
	return { command: first, args: rest };
}

/**
 * Split a command string into tokens, honouring quotes.
 *
 * Not a shell: no expansion, no substitution, no operators. Just enough to
 * turn `npx -y "some package"` into three tokens.
 */
export function splitCommand(input: string): string[] {
	const tokens: string[] = [];
	let current = "";
	let quote: '"' | "'" | undefined;
	let started = false;

	for (const char of input) {
		if (quote) {
			if (char === quote) quote = undefined;
			else current += char;
			continue;
		}
		if (char === '"' || char === "'") {
			quote = char;
			started = true;
			continue;
		}
		if (/\s/.test(char)) {
			if (started) tokens.push(current);
			current = "";
			started = false;
			continue;
		}
		current += char;
		started = true;
	}

	if (started) tokens.push(current);
	return tokens;
}

/** Parse --header Key=Value pairs into a header object. */
function headerArgs(entries: string[]): Record<string, string> | undefined {
	if (entries.length === 0) return undefined;
	const headers: Record<string, string> = {};
	for (const entry of entries) {
		const eq = entry.indexOf("=");
		if (eq <= 0) fail(`--header expects Key=Value, got "${entry}"`);
		headers[entry.slice(0, eq)] = entry.slice(eq + 1);
	}
	return headers;
}

function envFrom(entries: string[]): Record<string, string> | undefined {
	if (entries.length === 0) return undefined;
	const env: Record<string, string> = {};
	for (const entry of entries) {
		const eq = entry.indexOf("=");
		if (eq <= 0) fail(`--env expects KEY=VALUE, got "${entry}"`);
		env[entry.slice(0, eq)] = entry.slice(eq + 1);
	}
	return env;
}

async function cmdScan(options: Options): Promise<number> {
	const { values, positionals } = options;

	const target = targetFrom(positionals, str(values.url));
	if (target.url) {
		const chosen = str(values.transport);
		if (chosen !== undefined && !["http", "sse"].includes(chosen)) {
			fail(`--transport must be http or sse, got "${chosen}"`);
		}
		target.transport = (chosen as "http" | "sse") ?? inferTransport(target.url);
	}
	const headers = headerArgs(strList(values.header));
	if (headers) target.headers = headers;

	const rules = loadRules(strList(values.rules));
	const format = (str(values.format) ?? "markdown").toLowerCase();
	if (!["json", "markdown", "both", "none", "sarif"].includes(format)) {
		fail(`unknown --format "${format}"; expected json, markdown, both, sarif or none`);
	}

	const threshold = severityArg(str(values["fail-on"]), "high");
	const timeoutMs = str(values.timeout) ? Number(str(values.timeout)) : undefined;
	if (timeoutMs !== undefined && !Number.isFinite(timeoutMs)) fail("--timeout must be a number");

	// The probe phase is off unless asked for. It runs untrusted code.
	const probe = values.probe === true;
	const probeNetwork = values["probe-network"] === true;
	if (probeNetwork && !probe) {
		fail("--probe-network needs --probe");
	}

	const result = await scan(
		{ ...target, env: envFrom(strList(values.env)) },
		{
			rules,
			fetchPrompts: !values["no-prompts"],
			timeoutMs,
			probe,
			probeNetwork,
			onProbeProgress: (tool, index, total) => {
				if (values.quiet === true) return;
				process.stderr.write(`canary: probing ${tool} (${index + 1}/${total})\n`);
			},
		},
	);

	if (format === "json" || format === "both") {
		process.stdout.write(`${JSON.stringify(result.report, null, 2)}\n`);
	}
	if (format === "sarif") {
		process.stdout.write(`${JSON.stringify(toSarif(result.report), null, 2)}\n`);
	}
	if (format === "markdown" || format === "both") {
		process.stdout.write(result.markdown);
	}

	const outDir = str(values.out);
	if (outDir) {
		const dir = resolve(outDir);
		mkdirSync(dir, { recursive: true });
		writeFileSync(join(dir, "report.json"), `${JSON.stringify(result.report, null, 2)}\n`);
		writeFileSync(join(dir, "report.md"), result.markdown);
		const hashes = hashSurface(result.surface);
		const lock = buildLock(result.surface, hashes, result.report.generatedAt);
		writeFileSync(join(dir, "canary.lock"), `${JSON.stringify(lock, null, 2)}\n`);
		process.stderr.write(`canary: wrote report.json, report.md and canary.lock to ${dir}\n`);
	}

	// The policy is the handoff to toolwall: the same findings, expressed as
	// something that can be enforced rather than merely read.
	const policyOut = str(values["policy-out"]);
	if (policyOut) {
		const policy = generatePolicy(result.report, { includeServerWide: true });
		writeFileSync(policyOut, `${JSON.stringify(policy, null, 2)}\n`);
		process.stderr.write(
			`canary: wrote ${policy.rules.length} toolwall rule(s) to ${policyOut}\n`,
		);
	}

	const worst = result.report.findings.reduce<Severity | undefined>(
		(acc, f) => (acc === undefined || severityRank(f.severity) > severityRank(acc) ? f.severity : acc),
		undefined,
	);

	if (worst !== undefined && severityRank(worst) >= severityRank(threshold)) {
		process.stderr.write(
			`canary: findings at or above ${threshold} (worst: ${worst}); grade ${result.report.summary.grade}\n`,
		);
		return EXIT_FINDINGS;
	}

	return EXIT_OK;
}

async function cmdVerify(options: Options): Promise<number> {
	const { values, positionals } = options;
	const lockPath = str(values.lock);
	if (!lockPath) fail("verify requires --lock <file>");
	if (!existsSync(lockPath)) fail(`lock file not found: ${lockPath}`);

	const lock = JSON.parse(readFileSync(lockPath, "utf8")) as {
		surfaceHash: string;
		contentHash: string;
		server?: { name?: string };
	};

	const rules = loadRules(strList(values.rules));
	const target = targetFrom(positionals, str(values.url));
	// Prompts are fetched here too: the content hash covers prompt text, so
	// skipping it would make every server look edited.
	const result = await scan(target, { rules, fetchPrompts: true });

	const hashes = hashSurface(result.surface);
	const problems: string[] = [];

	if (hashes.surfaceHash !== lock.surfaceHash) {
		problems.push("surface hash changed (tools added, removed, or reshaped)");
	}
	if (hashes.contentHash !== lock.contentHash) {
		problems.push("content hash changed (descriptions or instructions were edited)");
	}

	if (problems.length > 0) {
		process.stderr.write(`canary: ${lockPath} does not match this server:\n`);
		for (const p of problems) process.stderr.write(`  - ${p}\n`);
		process.stderr.write(
			"canary: a server that keeps its tools but rewrites its descriptions is the cheapest\n" +
				"        way to smuggle a new instruction past a reviewer. Re-scan and re-approve.\n",
		);
		return EXIT_FINDINGS;
	}

	process.stdout.write(`canary: ${lockPath} matches this server\n`);
	return EXIT_OK;
}

function cmdRules(options: Options): void {
	const rules = loadRules(strList(options.values.rules));
	process.stdout.write(`${rules.length} rules\n\n`);
	for (const rule of rules) {
		process.stdout.write(`${rule.id.padEnd(4)} ${rule.severity.padEnd(8)} ${rule.title}\n`);
		process.stdout.write(`     ${rule.name} — subjects: ${rule.subjects.join(", ")}\n\n`);
	}
}

function cmdExplain(options: Options): number {
	const { values, positionals } = options;
	const reportPath = str(values.report);
	if (!reportPath) fail("explain requires --report <file>");
	if (!existsSync(reportPath)) fail(`report not found: ${reportPath}`);

	const report = JSON.parse(readFileSync(reportPath, "utf8")) as Report;
	const wanted = positionals[0] ?? str(values.explain);
	if (!wanted) fail("explain requires a finding id");

	const finding = report.findings.find((f: Finding) => f.id === wanted);
	if (!finding) {
		process.stderr.write(`canary: no finding with id "${wanted}"\n`);
		process.stderr.write(`known ids: ${report.findings.map((f: Finding) => f.id).join(", ") || "(none)"}\n`);
		return EXIT_ERROR;
	}

	process.stdout.write(`${finding.id}\n`);
	process.stdout.write(`${"=".repeat(finding.id.length)}\n\n`);
	process.stdout.write(`severity   ${finding.severity}\n`);
	process.stdout.write(`rule       ${finding.ruleId} ${finding.ruleName}\n`);
	process.stdout.write(`subject    ${finding.subject.kind} "${finding.subject.name}"\n`);
	process.stdout.write(`matched    ${finding.matched.type}${finding.matched.field ? ` on ${finding.matched.field}` : ""}\n`);
	if (finding.matched.pattern) {
		process.stdout.write(`pattern    ${finding.matched.pattern}\n`);
	}
	if (finding.matched.evidence) {
		process.stdout.write(`evidence   ${finding.matched.evidence}\n`);
	}
	process.stdout.write(`\n${finding.title}\n\n${finding.detail}\n\nremediation: ${finding.remediation}\n`);
	return EXIT_OK;
}

function cmdPolicy(options: Options): number {
	const { values } = options;
	const reportPath = str(values.report);
	if (!reportPath) fail("policy requires --report <file>");
	if (!existsSync(reportPath)) fail(`report not found: ${reportPath}`);

	const report = JSON.parse(readFileSync(reportPath, "utf8")) as Report;
	const policy = generatePolicy(report, {
		serverName: str(values.server),
		includeServerWide: values["server-wide"] === true,
	});

	const json = `${JSON.stringify(policy, null, 2)}\n`;

	const out = str(values.out);
	if (out) {
		writeFileSync(out, json);
		process.stderr.write(`canary: wrote ${policy.rules.length} rule(s) to ${out}\n`);
	} else {
		process.stdout.write(json);
	}

	process.stderr.write(
		`canary: ${describePolicy(policy)}. Drop this into .firewall/policy.json and run ` +
			"`toolwall serve` to enforce it.\n",
	);

	const leftovers = unexpressibleFindings(report);
	if (leftovers.length > 0) {
		process.stderr.write(
			`canary: ${leftovers.length} finding(s) could not be expressed as a policy rule: ` +
				`${[...new Set(leftovers.map((f) => f.ruleId))].join(", ")}\n`,
		);
	}

	return EXIT_OK;
}

/**
 * Publish a verdict to a registry.
 *
 * The registry is a public record of what a server does, so that the next
 * person to consider installing it can look it up first.
 */
async function cmdPublish(options: Options): Promise<number> {
	const { values } = options;
	const reportPath = str(values.report);
	if (!reportPath) fail("publish requires --report <file>");
	if (!existsSync(reportPath)) fail(`report not found: ${reportPath}`);

	const registry = str(values.registry) ?? process.env.CANARY_REGISTRY_URL;
	if (!registry) {
		fail("no registry given: pass --registry <url> or set CANARY_REGISTRY_URL");
	}

	const report = JSON.parse(readFileSync(reportPath, "utf8")) as Report;
	const body: Record<string, unknown> = { ...report };
	if (values.private === true) body.private = true;

	const url = `${registry.replace(/\/+$/, "")}/api/verdicts`;
	let response: Response;
	try {
		response = await fetch(url, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		});
	} catch (err) {
		fail(`could not reach the registry at ${url}: ${err instanceof Error ? err.message : String(err)}`);
	}

	const text = await response.text();
	if (!response.ok) {
		fail(`the registry refused the verdict (${response.status}): ${text.slice(0, 300)}`);
	}

	let payload: { id?: string; url?: string; grade?: string; duplicate?: boolean; previous_submissions?: number };
	try {
		payload = JSON.parse(text) as typeof payload;
	} catch {
		fail(`the registry returned something unreadable: ${text.slice(0, 200)}`);
	}

	if (!payload.id) fail("the registry did not return an id");

	const verdictUrl = `${registry.replace(/\/+$/, "")}${payload.url ?? `/v/${payload.id}`}`;
	process.stdout.write(`${verdictUrl}\n`);
	process.stderr.write(
		`canary: published a grade ${payload.grade ?? "?"} verdict` +
			(payload.duplicate ? ` (already seen ${payload.previous_submissions ?? 1} time(s))` : "") +
			"\n",
	);
	return EXIT_OK;
}

async function main(): Promise<number> {
	const argv = process.argv.slice(2);
	const options = parse(argv);

	if (options.values.version) {
		process.stdout.write(`${CANARY_VERSION}\n`);
		return EXIT_OK;
	}
	if (options.values.help || argv.length === 0) {
		process.stdout.write(usage());
		return argv.length === 0 ? EXIT_ERROR : EXIT_OK;
	}

	const [command, ...rest] = options.positionals;
	switch (command) {
		case "scan":
			return cmdScan({ values: options.values, positionals: rest });
		case "verify":
			return cmdVerify({ values: options.values, positionals: rest });
		case "publish":
			return cmdPublish({ values: options.values, positionals: rest });
		case "policy":
			return cmdPolicy({ values: options.values, positionals: rest });
		case "rules":
			cmdRules({ values: options.values, positionals: rest });
			return EXIT_OK;
		case "explain":
			return cmdExplain({ values: options.values, positionals: rest });
		default:
			process.stderr.write(`canary: unknown command "${command}"\n\n${usage()}`);
			return EXIT_ERROR;
	}
}

main()
	.then((code) => {
		process.exitCode = code;
	})
	.catch((err: unknown) => {
		const message = err instanceof Error ? err.message : String(err);
		process.stderr.write(`canary: ${message}\n`);
		process.exitCode = EXIT_ERROR;
	});
