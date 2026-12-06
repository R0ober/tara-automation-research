import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { registerHooks } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const maintenanceRoot = fileURLToPath(new URL("../", import.meta.url));
const piRuntime = `
export const DEFAULT_MAX_LINES = 4;
export const DEFAULT_MAX_BYTES = 256;
export function formatSize(bytes) { return bytes + " B"; }
export function truncateHead(content, limits) {
	const lines = content.split("\\n");
	if (lines.length <= limits.maxLines && Buffer.byteLength(content) <= limits.maxBytes) {
		return { content, truncated: false };
	}
	const outputLines = Math.min(limits.maxLines, lines.length);
	const truncated = lines.slice(0, outputLines).join("\\n");
	return {
		content: truncated,
		truncated: true,
		outputLines,
		outputBytes: Buffer.byteLength(truncated),
	};
}
export function withFileMutationQueue(_path, run) { return run(); }
`;
const typeboxRuntime = `
const identity = (value) => value;
export const Type = {
	Object: identity,
	Optional: identity,
	String: identity,
	Union: identity,
	Literal: identity,
};
`;

registerHooks({
	resolve(specifier, context, nextResolve) {
		if (specifier === "@earendil-works/pi-coding-agent") {
			return {
				url: `data:text/javascript,${encodeURIComponent(piRuntime)}`,
				shortCircuit: true,
			};
		}
		if (specifier === "typebox") {
			return {
				url: `data:text/javascript,${encodeURIComponent(typeboxRuntime)}`,
				shortCircuit: true,
			};
		}
		return nextResolve(specifier, context);
	},
});

const { compactReport, default: taraMaintenance } = await import(
	"../.pi/extensions/tara-maintenance/index.ts"
);

function createExtension() {
	const handlers = {};
	let tool;
	const pi = {
		on(event, handler) {
			handlers[event] = handler;
		},
		registerTool(definition) {
			tool = definition;
		},
	};
	taraMaintenance(pi);
	const context = { cwd: maintenanceRoot };
	return {
		call(input) {
			return handlers.tool_call({ toolName: "tara_maintenance", input }, context);
		},
		execute(input) {
			return tool.execute("tool-call", input, undefined, undefined, context);
		},
		shutdown() {
			return handlers.session_shutdown({}, context);
		},
	};
}

const parameters = {
	config_path: "config/maintenance.example.json",
	changes_path: "examples/changes.json",
};

test("Pi extension permits identical calls after successful completion", async (t) => {
	const extension = createExtension();
	t.after(() => extension.shutdown());

	assert.equal(extension.call(parameters), undefined);
	const first = await extension.execute(parameters);
	assert.equal(first.details.summary.total, 4);
	assert.equal(extension.call(parameters), undefined);
	const second = await extension.execute(parameters);
	assert.equal(second.details.summary.total, 4);
});

test("Pi extension forwards its inventory_mode argument", async (t) => {
	const extension = createExtension();
	const temporaryDirectory = await mkdtemp(join(maintenanceRoot, ".pi-index-mode-"));
	t.after(async () => {
		await extension.shutdown();
		await rm(temporaryDirectory, { recursive: true, force: true });
	});
	const taraPath = join(temporaryDirectory, "tara.json");
	const architecturePath = join(temporaryDirectory, "architecture.json");
	const changesPath = join(temporaryDirectory, "changes.json");
	const outputPath = join(temporaryDirectory, "report.json");
	await Promise.all([
		writeFile(
			taraPath,
			JSON.stringify({
				tara_metadata: { item_id: "ITEM-PI-INDEX-MODE" },
				threat_scenarios_and_attack_trees: [],
			}),
		),
		writeFile(
			architecturePath,
			JSON.stringify({
				item_definition: {
					item_id: "ITEM-PI-INDEX-MODE",
					software_inventory: {
						complete_for_item: true,
						product_aliases_resolved: true,
					},
				},
				components: [{ component_id: "COMP-PI-INDEX-MODE", name: "Controller" }],
			}),
		),
		writeFile(
			changesPath,
			JSON.stringify({
				changes: [
					{
						change_id: "PI-INDEX-MODE",
						type: "vulnerability",
						cve_id: "CVE-2026-0002",
						configurations: [],
						source: "Pi extension inventory-mode forwarding test",
					},
				],
			}),
		),
	]);

	await extension.execute({
		tara_path: taraPath,
		architecture_path: architecturePath,
		changes_path: changesPath,
		output_path: outputPath,
		inventory_mode: "closed",
	});

	const report = JSON.parse(await readFile(outputPath, "utf8"));
	assert.equal(report.recommendations[0].evidence.inventory_mode, "closed");
});

test("Pi extension deduplicates only running calls and canonicalizes paths", async (t) => {
	const extension = createExtension();
	const temporaryDirectory = await mkdtemp(join(maintenanceRoot, ".pi-index-"));
	t.after(async () => {
		await extension.shutdown();
		await rm(temporaryDirectory, { recursive: true, force: true });
	});
	const outputPath = join(temporaryDirectory, "report.json");
	const unaliased = { ...parameters, output_path: outputPath };
	const aliased = {
		config_path: "@config/maintenance.example.json",
		changes_path: "@examples/changes.json",
		output_path: `@${outputPath}`,
	};

	assert.equal(extension.call(aliased), undefined);
	const running = extension.execute(aliased);
	assert.equal(extension.call(unaliased)?.block, true);
	await assert.rejects(
		extension.execute(unaliased),
		/already running\. Wait for its tool result\./,
	);
	await running;
	assert.equal(JSON.parse(await readFile(outputPath, "utf8")).summary.total, 4);
	// A later handler may block this accepted call before execute starts.
	assert.equal(extension.call(unaliased), undefined);
	assert.equal(extension.call(unaliased), undefined);
});

test("Pi extension removes truncated report directories on shutdown", async (t) => {
	const extension = createExtension();
	t.after(() => extension.shutdown());

	const result = await extension.execute(parameters);
	assert.equal(result.details.truncated, true);
	const reportPath = result.details.outputPath;
	assert.equal(JSON.parse(await readFile(reportPath, "utf8")).summary.total, 4);

	await extension.shutdown();
	await assert.rejects(readFile(reportPath, "utf8"), { code: "ENOENT" });
});

test("Pi extension keeps every NVD recommendation visible when evidence is compacted", async (t) => {
	const extension = createExtension();
	t.after(() => extension.shutdown());

	const result = await extension.execute({
		...parameters,
		changes_path: "experiments/datasets/nvd-bbw/changes.json",
	});
	assert.equal(result.details.truncated, true);
	const text = result.content[0].text;
	assert.match(text, /Complete recommendation index \(8\)/);
	for (const changeId of [
		"NVD-CVE-2020-12351",
		"NVD-CVE-2022-0847",
		"NVD-CVE-2021-34434",
		"NVD-CVE-2020-22284",
		"NVD-CVE-2014-4883",
		"NVD-CVE-2020-22283",
		"NVD-CVE-2024-3935",
		"NVD-CVE-2024-10525",
	]) {
		assert.ok(text.includes(changeId), `missing ${changeId} from compacted tool output`);
	}
});

test("Pi compaction preserves NVD update metadata without configuration evidence", () => {
	const previousSnapshot = {
		snapshot_id: "history/CVE-2026-0001.json",
		sha256: "a".repeat(64),
		api_timestamp: "2026-01-01T00:00:00.000",
		api_url: "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-0001",
	};
	const currentSnapshot = {
		snapshot_id: "current/CVE-2026-0001.json",
		sha256: "b".repeat(64),
		api_timestamp: "2026-02-01T00:00:00.000",
		api_url: "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-0001",
	};
	const changes = [
		{
			field: "last_modified",
			operation: "modified",
			before: "2026-01-01T00:00:00.000",
			after: "2026-02-01T00:00:00.000",
			policy: "record_only",
		},
		{
			field: "vulnerability_status",
			operation: "modified",
			before: "Awaiting Analysis",
			after: "Analyzed",
			policy: "analyst_review",
		},
		{
			field: "cvss",
			operation: "modified",
			before: { v40: [], v31: [{ cvssData: { baseScore: 1 } }], v30: [], v2: [] },
			after: { v40: [], v31: [{ cvssData: { baseScore: 9 } }], v30: [], v2: [] },
			policy: "analyst_review",
		},
		{
			field: "cisa",
			operation: "modified",
			before: { exploit_added: null, action_due: null, required_action: "old", vulnerability_name: null },
			after: { exploit_added: "2026-02-01", action_due: "2026-02-22", required_action: "new", vulnerability_name: "updated" },
			policy: "analyst_review",
		},
		{
			field: "descriptions",
			operation: "modified",
			before: [{ lang: "en", value: "previous description" }],
			after: [{ lang: "en", value: "current description" }],
			policy: "analyst_review",
		},
		{
			field: "configurations",
			operation: "modified",
			before: [{ config_index: 0, nodes: [] }],
			after: [{ config_index: 0, nodes: [{ node_index: 0 }] }],
			policy: "analyst_review",
		},
	];
	const report = {
		schema_version: "1.0",
		recommendations: [
			{
				change_id: "NVD-CVE-2026-0001",
				vulnerability_id: "CVE-2026-0001",
				decision: "review_required",
				evidence: {
					cve_update: {
						schema_version: "1.0",
						change_class: "content_updated",
						raw_snapshots_differ: true,
						changed_fields: changes.map((change) => change.field),
						changes,
						previous_source_snapshot: previousSnapshot,
						current_source_snapshot: currentSnapshot,
					},
				},
			},
			{
				change_id: "NVD-CVE-2026-0002",
				vulnerability_id: "CVE-2026-0002",
				decision: "unresolved",
				evidence: {
					configuration_evaluation: {
						configurations: [{ nodes: [{ node_index: 0, rules: [{ large: "rule" }] }] }],
						positive_vulnerable_rules: [],
					},
					cve_update: {
						schema_version: "1.0",
						change_class: "no_monitored_change",
						raw_snapshots_differ: false,
						changed_fields: [],
						changes: [],
						previous_source_snapshot: previousSnapshot,
						current_source_snapshot: previousSnapshot,
					},
				},
			},
		],
	};

	const compacted = JSON.parse(compactReport(report));
	assert.equal(compacted.recommendations.length, 2);
	assert.deepEqual(
		compacted.recommendations.map((recommendation) => recommendation.vulnerability_id),
		["CVE-2026-0001", "CVE-2026-0002"],
	);
	const [first, second] = compacted.recommendations;
	assert.equal(first.change_id, "NVD-CVE-2026-0001");
	assert.equal(first.decision, "review_required");
	assert.equal(second.decision, "unresolved");
	assert.equal(Object.hasOwn(first.evidence, "configuration_evaluation"), false);
	assert.equal(first.evidence.cve_update.change_class, "content_updated");
	assert.equal(first.evidence.cve_update.raw_snapshots_differ, true);
	assert.deepEqual(first.evidence.cve_update.changed_fields, [
		"last_modified",
		"vulnerability_status",
		"cvss",
		"cisa",
		"descriptions",
		"configurations",
	]);
	assert.deepEqual(
		first.evidence.cve_update.changes.map(({ field, operation, policy }) => ({
			field,
			operation,
			policy,
		})),
		changes.map(({ field, operation, policy }) => ({ field, operation, policy })),
	);
	for (const change of first.evidence.cve_update.changes) {
		assert.equal(change.before, "[omitted; see complete authoritative JSON report]");
		assert.equal(change.after, "[omitted; see complete authoritative JSON report]");
	}
	assert.deepEqual(first.evidence.cve_update.previous_source_snapshot, previousSnapshot);
	assert.deepEqual(first.evidence.cve_update.current_source_snapshot, currentSnapshot);
	assert.equal(second.evidence.cve_update.change_class, "no_monitored_change");
	assert.equal(second.evidence.configuration_evaluation.configurations[0].nodes[0].rules, undefined);
	assert.equal(report.recommendations[0].evidence.cve_update.changes[0].before, changes[0].before);
});

test("Pi extension compacts NVD updates and retains the authoritative report", async (t) => {
	const extension = createExtension();
	const temporaryDirectory = await mkdtemp(join(maintenanceRoot, ".pi-index-update-"));
	t.after(async () => {
		await extension.shutdown();
		await rm(temporaryDirectory, { recursive: true, force: true });
	});
	const taraPath = join(temporaryDirectory, "tara.json");
	const architecturePath = join(temporaryDirectory, "architecture.json");
	const changesPath = join(temporaryDirectory, "changes.json");
	const outputPath = join(temporaryDirectory, "report.json");
	const largeDescriptions = [];
	const changes = [];
	for (const [position, cveId] of ["CVE-2026-1001", "CVE-2026-1002"].entries()) {
		const previousHash = String(position + 1).repeat(64);
		const currentHash = String(position + 3).repeat(64);
		const previousSnapshot = {
			snapshot_id: `history/${cveId}.json`,
			sha256: previousHash,
			api_timestamp: "2026-01-01T00:00:00.000",
			api_url: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${cveId}`,
		};
		const currentSnapshot = {
			snapshot_id: `current/${cveId}.json`,
			sha256: currentHash,
			api_timestamp: "2026-02-01T00:00:00.000",
			api_url: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${cveId}`,
		};
		const before = `previous-${cveId}-${"x".repeat(2000)}`;
		const after = `current-${cveId}-${"y".repeat(2000)}`;
		largeDescriptions.push(before, after);
		changes.push({
			change_id: `NVD-${cveId}`,
			type: "vulnerability",
			cve_id: cveId,
			configurations: [],
			source: "NVD",
			source_url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
			source_snapshot: currentSnapshot,
			cve_update: {
				schema_version: "1.0",
				change_class: "content_updated",
				raw_snapshots_differ: true,
				changed_fields: ["descriptions"],
				changes: [
					{
						field: "descriptions",
						operation: "modified",
						before: [{ lang: "en", value: before }],
						after: [{ lang: "en", value: after }],
						policy: "analyst_review",
					},
				],
				previous_source_snapshot: previousSnapshot,
				current_source_snapshot: currentSnapshot,
			},
		});
	}
	await Promise.all([
		writeFile(
			taraPath,
			JSON.stringify({
				tara_metadata: { item_id: "ITEM-PI-INDEX-UPDATE" },
				threat_scenarios_and_attack_trees: [],
			}),
		),
		writeFile(
			architecturePath,
			JSON.stringify({
				item_definition: { item_id: "ITEM-PI-INDEX-UPDATE" },
				components: [],
			}),
		),
		writeFile(changesPath, JSON.stringify({ changes })),
	]);

	const result = await extension.execute({
		tara_path: taraPath,
		architecture_path: architecturePath,
		changes_path: changesPath,
		output_path: outputPath,
	});
	assert.equal(result.details.truncated, true);
	assert.equal(result.details.outputPath, outputPath);
	const text = result.content[0].text;
	assert.match(text, /Complete recommendation index \(2\)/);
	for (const change of changes) {
		const update = change.cve_update;
		assert.ok(text.includes(change.change_id));
		assert.ok(text.includes(change.cve_id));
		assert.ok(text.includes("unresolved"));
		assert.ok(text.includes("change_class: content_updated"));
		assert.ok(text.includes('changed_fields: ["descriptions"]'));
		assert.ok(text.includes("field: descriptions | operation: modified | policy: analyst_review"));
		assert.ok(text.includes("raw_snapshots_differ: true"));
		assert.ok(text.includes(update.previous_source_snapshot.snapshot_id));
		assert.ok(text.includes(update.previous_source_snapshot.sha256));
		assert.ok(text.includes(update.current_source_snapshot.snapshot_id));
		assert.ok(text.includes(update.current_source_snapshot.sha256));
	}
	assert.ok(text.includes("[omitted; see complete authoritative JSON report]"));
	assert.ok(text.includes(`Complete report: ${outputPath}`));
	for (const description of largeDescriptions) assert.equal(text.includes(description), false);

	const authoritative = JSON.parse(await readFile(outputPath, "utf8"));
	assert.equal(authoritative.recommendations.length, 2);
	for (const [position, recommendation] of authoritative.recommendations.entries()) {
		assert.deepEqual(
			recommendation.evidence.cve_update.changes[0].before,
			changes[position].cve_update.changes[0].before,
		);
		assert.deepEqual(
			recommendation.evidence.cve_update.changes[0].after,
			changes[position].cve_update.changes[0].after,
		);
	}
});

test("Pi compaction retains enrichment summaries and caps relationship paths", () => {
	const paths = Array.from({ length: 5 }, (_, index) => ({
		cwe: "CWE-306",
		capec: `CAPEC-${100 + index}`,
		attack: [`T107${index}`],
	}));
	const report = {
		recommendations: [
			{
				change_id: "NVD-CVE-2026-0003",
				vulnerability_id: "CVE-2026-0003",
				decision: "review_required",
				rationale_class: "kev_added",
				evidence: {
					enrichment: {
						kev: {
							status: "added",
							date_added: "2026-11-15",
							due_date: "2026-12-01",
							ransomware_use: "Known",
							cwes: [],
						},
						epss: { score: 0.42, percentile: 0.97 },
						relationship: { paths, counts: { paths: 5, unresolved_edges: 0 } },
					},
				},
			},
		],
	};

	const compacted = JSON.parse(compactReport(report));
	const enrichment = compacted.recommendations[0].evidence.enrichment;
	assert.equal(enrichment.kev.status, "added");
	assert.equal(enrichment.epss.percentile, 0.97);
	assert.equal(enrichment.relationship.paths.length, 3);
	assert.equal(enrichment.relationship.counts.paths, 5);
	assert.equal(report.recommendations[0].evidence.enrichment.relationship.paths.length, 5);
});
