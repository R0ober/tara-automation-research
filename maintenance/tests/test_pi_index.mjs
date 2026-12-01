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

const { default: taraMaintenance } = await import(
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
