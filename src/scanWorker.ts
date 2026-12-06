import { parentPort } from "worker_threads";
import { scanDocumentWithConfiguration } from "./scanEngine";
import type { ScanRequest, ScanResponse } from "./scanProtocol";

// Only source snapshots cross this boundary. No workspace files or project scripts are loaded.
parentPort?.on("message", ({ id, input }: ScanRequest) => {
	let response: ScanResponse;
	try {
		const settings: Record<string, unknown> = { ...input.settings };
		for (const [id, enabled] of Object.entries(input.settings.frameworks ?? {})) { settings[`frameworks.${id}`] = enabled; }
		const lines = input.text.split(/\r?\n/);
		const findings = scanDocumentWithConfiguration({ languageId: input.languageId, uri: { fsPath: input.filePath },
			lineCount: lines.length, lineAt: line => ({ text: lines[line] ?? "" }), getText: () => input.text },
			{ get<T>(key: string, fallback: T): T { return settings[key] as T ?? fallback; } });
		const wire = findings.map(({ rule, ...finding }) => ({ ...finding, ruleId: rule.id }));
		const bytes = Buffer.byteLength(JSON.stringify(wire), "utf8");
		if (bytes > 8 * 1024 * 1024) { throw new Error("Scan results exceed the 8 MiB per-file result limit."); }
		response = { id, findings: wire, bytes };
	} catch (error) {
		response = { id, error: error instanceof Error ? error.message : String(error) };
	}
	parentPort?.postMessage(response);
});
