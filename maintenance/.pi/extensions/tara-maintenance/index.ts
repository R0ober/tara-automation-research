import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	DEFAULT_MAX_BYTES,
	DEFAULT_MAX_LINES,
	truncateHead,
	withFileMutationQueue,
	type ExtensionAPI,
} from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { absolutePath, resolveConfigPath, resolveOutputPath, runBaseline } from "./runner.ts";

interface MaintenanceDetails {
	summary: unknown;
	outputPath?: string;
	truncated: boolean;
}

const PATH_FIELDS: Record<string, true> = {
	tara_path: true,
	architecture_path: true,
	changes_path: true,
	output_path: true,
	kev_previous_path: true,
	kev_path: true,
	epss_path: true,
	attack_bundle_path: true,
	cwe_capec_path: true,
	capec_attack_path: true,
	enrichment_manifest_path: true,
};

const RUNNING_REASON =
	"This identical TARA analysis is already running. Wait for its tool result.";
const OMITTED_UPDATE_DETAIL = "[omitted; see complete authoritative JSON report]";

function invocationSignature(input: Record<string, unknown>, cwd: string): string {
	const normalized = Object.entries(input)
		.sort(([left], [right]) => left.localeCompare(right))
		.map(([key, value]) => {
			if (typeof value !== "string") return [key, value];
			if (key === "config_path") return [key, resolveConfigPath(value)];
			if (PATH_FIELDS[key]) return [key, absolutePath(value, cwd)];
			return [key, value];
		});
	return JSON.stringify(normalized);
}

function recommendationIndex(report: Record<string, unknown>): string {
	const recommendations = Array.isArray(report.recommendations) ? report.recommendations : [];
	const rows = recommendations.map((raw) => {
		const recommendation = raw as Record<string, unknown>;
		const evidence = (recommendation.evidence || {}) as Record<string, unknown>;
		const matched = Array.isArray(evidence.matched_components)
			? evidence.matched_components.flatMap((item) => {
					const component = item as Record<string, unknown>;
					return Array.isArray(component.matched_by) ? component.matched_by.map(String) : [];
				})
			: [];
		const matchedBy = [...new Set(matched)].sort().join(",") || "none";
		const subject = recommendation.vulnerability_id || recommendation.component_id || "";
		const row =
			`- ${recommendation.change_id} | ${subject} | ${recommendation.decision} | ` +
			`matched_by: ${matchedBy}`;
		const update = evidence.cve_update;
		if (!update || typeof update !== "object" || Array.isArray(update)) return row;
		const typedUpdate = update as Record<string, unknown>;
		const previous = (typedUpdate.previous_source_snapshot || {}) as Record<string, unknown>;
		const current = (typedUpdate.current_source_snapshot || {}) as Record<string, unknown>;
		const changes = Array.isArray(typedUpdate.changes) ? typedUpdate.changes : [];
		return [
			row,
			`  cve_update | change_class: ${typedUpdate.change_class} | ` +
				`changed_fields: ${JSON.stringify(typedUpdate.changed_fields)} | ` +
				`raw_snapshots_differ: ${typedUpdate.raw_snapshots_differ} | ` +
				`before_after: ${OMITTED_UPDATE_DETAIL}`,
			`  previous_source_snapshot | snapshot_id: ${previous.snapshot_id} | sha256: ${previous.sha256}`,
			`  current_source_snapshot | snapshot_id: ${current.snapshot_id} | sha256: ${current.sha256}`,
			...changes.map((rawChange) => {
				const change = rawChange as Record<string, unknown>;
				return (
					`  change | field: ${change.field} | operation: ${change.operation} | ` +
					`policy: ${change.policy}`
				);
			}),
		].join("\n");
	});
	return `Complete recommendation index (${rows.length}):\n${rows.join("\n")}`;
}

export function compactReport(report: Record<string, unknown>): string {
	const recommendations = Array.isArray(report.recommendations) ? report.recommendations : [];
	const compacted = recommendations.map((raw) => {
		const recommendation = raw as Record<string, unknown>;
		const evidence = (recommendation.evidence || {}) as Record<string, unknown>;
		const evaluation = evidence.configuration_evaluation;
		const update = evidence.cve_update;
		const hasEvaluation =
			!!evaluation && typeof evaluation === "object" && !Array.isArray(evaluation);
		const hasUpdate = !!update && typeof update === "object" && !Array.isArray(update);
		const hasEnrichment =
			!!evidence.enrichment && typeof evidence.enrichment === "object";
		if (!hasEvaluation && !hasUpdate && !hasEnrichment) return recommendation;

		const compactedEvidence = { ...evidence };
		if (hasEvaluation) {
			const typedEvaluation = evaluation as Record<string, unknown>;
			const configurations = Array.isArray(typedEvaluation.configurations)
				? typedEvaluation.configurations.map((rawConfiguration) => {
						const configuration = rawConfiguration as Record<string, unknown>;
						const nodes = Array.isArray(configuration.nodes)
							? configuration.nodes.map((rawNode) => {
									const { rules: _rules, ...nodeSummary } = rawNode as Record<string, unknown>;
									return nodeSummary;
								})
							: configuration.nodes;
						return { ...configuration, nodes };
					})
				: typedEvaluation.configurations;
			compactedEvidence.configuration_evaluation = { ...typedEvaluation, configurations };
		}
		const enrichment = evidence.enrichment as Record<string, unknown> | undefined;
		if (enrichment && typeof enrichment === "object" && !Array.isArray(enrichment)) {
			const relationship = enrichment.relationship as Record<string, unknown> | undefined;
			compactedEvidence.enrichment = relationship
				? {
						...enrichment,
						relationship: {
							...relationship,
							paths: Array.isArray(relationship.paths)
								? relationship.paths.slice(0, 3)
								: relationship.paths,
						},
					}
				: enrichment;
		}
		if (hasUpdate) {
			const typedUpdate = update as Record<string, unknown>;
			const changes = Array.isArray(typedUpdate.changes)
				? typedUpdate.changes.map((rawChange) => ({
						...(rawChange as Record<string, unknown>),
						before: OMITTED_UPDATE_DETAIL,
						after: OMITTED_UPDATE_DETAIL,
					}))
				: typedUpdate.changes;
			compactedEvidence.cve_update = { ...typedUpdate, changes };
		}
		return { ...recommendation, evidence: compactedEvidence };
	});
	return JSON.stringify({ ...report, recommendations: compacted }, null, 2);
}

export default function taraMaintenance(pi: ExtensionAPI) {
	const pendingInvocations = new Set<string>();
	const temporaryDirectories = new Set<string>();

	pi.on("session_start", () => {
		pendingInvocations.clear();
	});
	pi.on("session_shutdown", async () => {
		await Promise.all(
			[...temporaryDirectories].map((directory) =>
				rm(directory, { recursive: true, force: true }),
			),
		);
		temporaryDirectories.clear();
	});
	pi.on("tool_call", (event, ctx) => {
		if (event.toolName !== "tara_maintenance") return;
		const signature = invocationSignature(event.input, ctx.cwd);
		if (pendingInvocations.has(signature)) {
			return {
				block: true,
				reason: RUNNING_REASON,
			};
		}
	});

	pi.registerTool({
		name: "tara_maintenance",
		label: "TARA maintenance",
		description:
			"Evaluate vulnerability and component-change JSON against an existing TARA and item architecture. Returns deterministic review_required, no_review, or unresolved decisions with evidence. Evaluates NVD configuration AND/OR/negation, vulnerable products, required platforms, exact/wildcard CPEs, and numeric version ranges. Compared NVD CVEs include evidence.cve_update with change_class, ordered field operations/policies, and previous/current snapshot provenance. Compacted output omits detailed configuration rules and update before/after values; the returned complete report path identifies the authoritative JSON. Inventory mode defaults to open, so absent software is unknown rather than presumed absent; closed requires an explicit complete-inventory declaration. Optional KEV/EPSS/ATT&CK enrichment adds evidence.enrichment, rationale_class, and priority_order when inputs are supplied; without them the report is unchanged. Does not fetch feeds or update risk ratings.",
		promptSnippet: "Triage TARA vulnerability and component changes with inspectable evidence",
		promptGuidelines: [
			"Use tara_maintenance when the user asks whether new vulnerabilities or component changes require review of an existing TARA.",
			"Preserve tara_maintenance decisions verbatim; do not reclassify unresolved cases as no_review or invent missing applicability evidence.",
			"When presenting tara_maintenance results, identify the matched components, existing attack steps, or missing mappings that support each recommendation.",
			"For compared NVD CVEs, explain evidence.cve_update using its change_class, changed_fields, per-field operations/policies, and snapshot provenance; never infer an update from prose or a hash difference alone.",
			"When detailed evidence is compacted, use the returned complete report path as the authoritative JSON source. Omitted before/after values do not mean unchanged; do not reconstruct or invent them.",
			"Use a completed tool result to answer. Repeat the same call only when the user explicitly requests another run or the inputs change; do not rerun just to inspect compacted evidence.",
			"Inventory mode defaults to open. Use closed only when the architecture explicitly declares a complete item software inventory with resolved product aliases; platform matches and missing software must not be presented as vulnerable-component matches.",
		],
		parameters: Type.Object(
			{
				config_path: Type.Optional(
					Type.String({ description: "Optional maintenance configuration JSON path" }),
				),
				tara_path: Type.Optional(Type.String({ description: "Overrides configured TARA JSON path" })),
				architecture_path: Type.Optional(
					Type.String({ description: "Overrides configured item architecture JSON path" }),
				),
				changes_path: Type.Optional(
					Type.String({ description: "Overrides configured vulnerability/component change JSON path" }),
				),
				output_path: Type.Optional(
					Type.String({ description: "Optional report path within maintenance/" }),
				),
				inventory_mode: Type.Optional(
					Type.Union([Type.Literal("open"), Type.Literal("closed")], {
						description: "Inventory completeness assumption (default: open)",
					}),
				),
				kev_previous: Type.Optional(
					Type.String({ description: "Previous frozen KEV catalogue CSV" }),
				),
				kev: Type.Optional(Type.String({ description: "Current frozen KEV catalogue CSV" })),
				epss: Type.Optional(
					Type.String({ description: "Frozen EPSS score file (CSV or CSV.GZ)" }),
				),
				attack_bundle: Type.Optional(
					Type.String({ description: "ATT&CK STIX bundle" }),
				),
				cwe_capec: Type.Optional(
					Type.String({ description: "Derived CWE to CAPEC mapping table" }),
				),
				capec_attack: Type.Optional(
					Type.String({ description: "Derived CAPEC to ATT&CK mapping table" }),
				),
				enrichment_retrieved_at: Type.Optional(
					Type.String({ description: "Retrieval date recorded for current snapshots" }),
				),
				kev_previous_retrieved_at: Type.Optional(
					Type.String({ description: "Retrieval date recorded for the previous KEV snapshot" }),
				),
				enrichment_manifest: Type.Optional(
					Type.String({ description: "Dataset manifest used to verify enrichment artifact hashes" }),
				),
			},
			{ additionalProperties: false },
		),

		async execute(_toolCallId, params, signal, _onUpdate, ctx) {
			const signature = invocationSignature(params, ctx.cwd);
			if (pendingInvocations.has(signature)) {
				throw new Error(RUNNING_REASON);
			}
			pendingInvocations.add(signature);
			try {
				const absoluteOutputPath = params.output_path
					? resolveOutputPath(params.output_path, ctx.cwd)
					: undefined;
				const paths = {
					configPath: params.config_path,
					taraPath: params.tara_path,
					architecturePath: params.architecture_path,
					changesPath: params.changes_path,
					outputPath: absoluteOutputPath,
					inventoryMode: params.inventory_mode,
					kevPreviousPath: params.kev_previous,
					kevPath: params.kev,
					epssPath: params.epss,
					attackBundlePath: params.attack_bundle,
					cweCapecPath: params.cwe_capec,
					capecAttackPath: params.capec_attack,
					enrichmentRetrievedAt: params.enrichment_retrieved_at,
					kevPreviousRetrievedAt: params.kev_previous_retrieved_at,
					enrichmentManifestPath: params.enrichment_manifest,
				};
				const run = () => runBaseline(paths, ctx.cwd, signal);
				const result = absoluteOutputPath
					? await withFileMutationQueue(absoluteOutputPath, run)
					: await run();

			const truncation = truncateHead(result.rendered, {
				maxLines: DEFAULT_MAX_LINES,
				maxBytes: DEFAULT_MAX_BYTES,
			});
			const compacted = truncation.truncated ? compactReport(result.report) : result.rendered;
			const compactTruncation = truncateHead(compacted, {
				maxLines: DEFAULT_MAX_LINES,
				maxBytes: DEFAULT_MAX_BYTES,
			});
			let outputPath = result.outputPath;
			if (truncation.truncated && !outputPath) {
				const temporaryDirectory = await mkdtemp(join(tmpdir(), "tara-maintenance-"));
				temporaryDirectories.add(temporaryDirectory);
				outputPath = join(temporaryDirectory, "report.json");
				await writeFile(outputPath, result.rendered, "utf8");
			}

			let text = truncation.truncated
				? `${recommendationIndex(result.report)}\n\n${compactTruncation.content}`
				: truncation.content;
			if (truncation.truncated) {
				text +=
					`\n\n[Detailed rule, inventory-entry, and NVD update before/after evidence was compacted. ` +
					`Complete report: ${outputPath}]\n` +
					"Answer from this completed result now. Do not call tara_maintenance again for the same inputs unless the user explicitly requests another run or the inputs change.";
			} else if (outputPath) {
				text += `\n\n[Complete report: ${outputPath}]`;
			}
			const details: MaintenanceDetails = {
				summary: result.report.summary,
				outputPath,
				truncated: truncation.truncated,
			};
			return {
				content: [{ type: "text", text }],
				details,
			};
			} finally {
				pendingInvocations.delete(signature);
			}
		},
	});
}
