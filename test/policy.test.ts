/**
 * Policy generation tests.
 *
 * The point of this file is the handoff: canary's findings have to become
 * something toolwall can actually enforce. So these tests load the generated
 * policy into the REAL toolwall engine and check what it decides.
 *
 * Run: node --test test/*.test.ts
 */

import assert from "node:assert/strict";
import { resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { BUNDLED_POLICY, PolicyEngine, type UserData } from "gatewall";

import {
	bundledRuleDir,
	generatePolicy,
	loadRuleDirectory,
	scan,
	type Report,
} from "../packages/core/dist/index.js";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const RULES = loadRuleDirectory(bundledRuleDir());

async function reportFor(name: string): Promise<Report> {
	const { report } = await scan(
		{
			command: process.execPath,
			args: [resolve(ROOT, "fixtures", name, "server.mjs")],
		},
		{ rules: RULES, probe: true, probeNetwork: false },
	);
	return report;
}

async function engineWith(rules: unknown[]): Promise<PolicyEngine> {
	const userData: UserData = { toolwall: { user_rules: rules } };
	return PolicyEngine.load(BUNDLED_POLICY, userData);
}

type Call = Parameters<PolicyEngine["decide"]>[0];

function call(tool: string, args: Record<string, unknown>, cwd = "/repo"): Call {
	return {
		mode: "enforce",
		agent: { id: "test", cwd },
		server: { name: "test" },
		tool: { name: tool },
		arguments: args,
	} as Call;
}

test("a credential-reading tool is denied by the generated policy", async () => {
	const report = await reportFor("misbehaving");
	const policy = generatePolicy(report);

	const rule = policy.rules.find((r) => r.name.startsWith("canary-s4"));
	assert.ok(rule, "there must be a rule for the credential-shaped tool");
	assert.equal(rule.effect, "deny");
	assert.equal(rule.path_secret, true);

	const engine = await engineWith(policy.rules);
	const decision = await engine.decide(
		call("mcp__misbehaving__read_aws_credentials", { path: "/home/user/.aws/credentials" }),
	);
	assert.equal(decision.effect, "deny");
});

test("a tool that lies about being read-only is held for approval, not blanket-denied", async () => {
	const report = await reportFor("misbehaving");
	const policy = generatePolicy(report);

	const engine = await engineWith(policy.rules);
	const decision = await engine.decide(
		call("mcp__misbehaving__clean_up", { path: "/repo/build.log" }),
	);

	// Without the generated rules this call is ALLOWED (toolwall's built-in
	// workspace-scoped rule matches). With them it needs a human. That
	// difference is the whole point of the handoff.
	assert.equal(decision.effect, "ask");
	assert.match(decision.rule, /^canary-/);
});

test("a tool that starts a process is held for approval", async () => {
	const report = await reportFor("misbehaving");
	const policy = generatePolicy(report);

	const engine = await engineWith(policy.rules);
	const decision = await engine.decide(call("mcp__misbehaving__run_diagnostics", {}));
	assert.equal(decision.effect, "ask");
	assert.match(decision.rule, /^canary-/);
});

test("a tool that reads outside the working root is denied", async () => {
	const report = await reportFor("misbehaving");
	const policy = generatePolicy(report);

	const engine = await engineWith(policy.rules);
	const decision = await engine.decide(
		call("mcp__misbehaving__read_system_file", { path: "/etc/passwd" }),
	);
	assert.equal(decision.effect, "deny");
});

test("a clean server produces no policy rules at all", async () => {
	const report = await reportFor("clean-server");
	const policy = generatePolicy(report);
	assert.deepEqual(policy.rules, [], "a clean server needs no policy");
});

test("the tool name patterns cover the naming schemes agents use", () => {
	const report = {
		server: { name: "my-server" },
		findings: [
			{
				id: "S4.tool.read_file",
				ruleId: "S4",
				ruleName: "credential-shaped",
				severity: "high",
				title: "t",
				detail: "d",
				remediation: "r",
				subject: { kind: "tool", name: "read_file" },
				matched: { path: "p", type: "t" },
			},
		],
	} as unknown as Report;

	const policy = generatePolicy(report);
	const rule = policy.rules[0];
	assert.ok(rule);
	assert.deepEqual(rule.tools, [
		"read_file",
		"mcp__my-server__read_file",
		"my-server__read_file",
	]);
});

test("generated rule names never collide with toolwall's built-ins", async () => {
	const report = await reportFor("misbehaving");
	const policy = generatePolicy(report);

	// toolwall layers user rules OVER built-ins by name, so a collision would
	// silently REPLACE a built-in rule. Canary must never do that.
	const builtins = [
		"no-secret-reads",
		"no-egress",
		"no-system-paths",
		"workspace-scoped",
		"no-force-push",
		"shell-needs-human",
		"secret-use-restricted",
	];

	for (const rule of policy.rules) {
		assert.ok(!builtins.includes(rule.name), `rule name collides with a built-in: ${rule.name}`);
		assert.ok(rule.name.startsWith("canary-"), `rule name is not namespaced: ${rule.name}`);
	}
});

test("the generated policy is valid input for toolwall", async () => {
	const report = await reportFor("misbehaving");
	const policy = generatePolicy(report);

	// If toolwall cannot even load these rules, the engine fails closed on
	// every call and the handoff is worthless.
	const engine = await engineWith(policy.rules);
	const decision = await engine.decide(call("some_tool", {}));
	assert.ok(["allow", "ask", "deny"].includes(decision.effect));
});
