import type { SecurityFinding } from "./types";
import type { FrameworkId } from "./types";

export interface ScanSettings {
	severity: string;
	ignoredRules: string[];
	javascriptAnalysis: string;
	minimumConfidence?: string;
	frameworks?: Partial<Record<FrameworkId, boolean>>;
}
export interface ScanInput {
	filePath: string;
	languageId: string;
	text: string;
	settings: ScanSettings;
}
export type WireFinding = Omit<SecurityFinding, "rule"> & { ruleId: string };
export interface ScanRequest { id: number; input: ScanInput; }
export type ScanResponse = { id: number; findings: WireFinding[]; bytes: number }
	| { id: number; error: string };
