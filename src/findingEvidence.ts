import type { EvidenceReference, FindingEvidence, SecurityFinding } from "./types";

export const EVIDENCE_LABELS: Record<FindingEvidence["method"], string> = {
	pattern: "Line pattern", syntax: "Parsed syntax", "input-reference": "Request-style input reference", "missing-configuration": "Configuration absence",
};
const observations: Record<string, string> = {
	"A03-EVAL-INJECTION": "An eval or Function execution site was identified in parsed code.",
	"A03-XSS-INNERHTML": "A DOM HTML write was identified in parsed code.",
	"A03-SQL-INJECTION": "A dynamically constructed query was identified at a query execution site.",
	"A03-COMMAND-INJECTION": "A potentially unsafe process execution site was identified in parsed code.",
	"JS-CHILD-PROCESS-USER-INPUT": "A child-process execution site was identified in parsed code.",
	"JS-DANGEROUS-INNER-HTML": "React dangerouslySetInnerHTML receives a value that is not a direct string literal.",
	"JS-SETTIMEOUT-STRING": "A timer receives a string literal or a string-building expression instead of a direct callback.",
	"JS-SENSITIVE-STORAGE": "Browser storage receives a key whose name suggests sensitive data.",
	"REACT-IFRAME-SRCDOC": "A JSX iframe receives a non-literal srcDoc value without a known script-restricting sandbox.",
	"REACT-CREATE-ELEMENT-HTML": "An imported React createElement call supplies non-literal HTML to a native element.",
	"REDUX-SENSITIVE-PERSISTENCE": "A redux-persist whitelist explicitly selects a sensitive-looking key not excluded by a known literal blacklist. Contents and storage protection were not verified.",
	"REDUX-DEVTOOLS-ENABLED": "Imported Redux Toolkit configureStore options explicitly set devTools to true. The build environment was not established.",
	"EXPRESS-SESSION-COOKIE-FLAGS": "Imported express-session options explicitly disable a session cookie protection. Deployment requirements were not established.",
	"EXPRESS-TRUST-PROXY": "An Express-created application explicitly sets trust proxy to true. Network topology and forwarded-header sanitization were not verified.",
};

export function patternEvidence(documentLevel = false): FindingEvidence {
	return documentLevel
		? { method: "missing-configuration", confidence: "low", summary: "Required configuration was not found in this file. It may be supplied elsewhere; runtime configuration was not checked." }
		: { method: "pattern", confidence: "low", summary: "A source pattern matched. Review how input reaches this code before treating it as a confirmed vulnerability. Input origin and sanitization have not been established." };
}

export function syntaxEvidence(ruleId: string, references: EvidenceReference[]): FindingEvidence {
	const observation = observations[ruleId] ?? "A risky operation was identified in parsed code.";
	return references.length
		? { method: "input-reference", confidence: "medium", summary: `${observation} A request-style expression appears in the checked value. Names are heuristic; data flow, sanitization, and exploitability are not proven.`, references }
		: { method: "syntax", confidence: "medium", summary: `${observation} Input origin and exploitability have not been established.` };
}

/** Saved reports are untrusted data; accept only bounded, known evidence fields. */
export function normalizeEvidence(value: unknown): FindingEvidence | undefined {
	if (!value || typeof value !== "object") { return undefined; }
	const evidence = value as Partial<FindingEvidence>;
	if (!evidence.method || !Object.prototype.hasOwnProperty.call(EVIDENCE_LABELS, evidence.method)
		|| !["low", "medium"].includes(evidence.confidence ?? "") || typeof evidence.summary !== "string" || !evidence.summary.trim()) { return undefined; }
	const expected = evidence.method === "pattern" || evidence.method === "missing-configuration" ? "low" : "medium";
	if (evidence.confidence !== expected) { return undefined; }
	const references: EvidenceReference[] = [];
	if (Array.isArray(evidence.references)) {
		for (const item of evidence.references.slice(0, 8)) {
			if (!item || typeof item.text !== "string" || !item.text.trim() || ![item.line, item.startChar, item.endLine, item.endChar].every(number => Number.isSafeInteger(number) && number >= 0)
				|| item.endLine < item.line || item.line === item.endLine && item.endChar < item.startChar) { continue; }
			references.push({ text: item.text.slice(0, 160), line: item.line, startChar: item.startChar, endLine: item.endLine, endChar: item.endChar });
		}
	}
	if (evidence.method === "input-reference" && !references.length) { return undefined; }
	return { method: evidence.method, confidence: evidence.confidence!, summary: evidence.summary.slice(0, 1000), ...(evidence.method === "input-reference" && references.length ? { references } : {}) };
}

export function findingEvidence(finding: SecurityFinding): FindingEvidence {
	return normalizeEvidence(finding.evidence) ?? patternEvidence(!!finding.documentLevel);
}
