import { SecurityFinding } from "./types";
import { escapeHtml } from "./reportUtils";
import { EVIDENCE_LABELS, findingEvidence } from "./findingEvidence";
import { FRAMEWORK_LABELS } from "./frameworkSupport";

/** Illustrative alternatives are scoped to the language and task they actually support. */
export function findingExample(finding: SecurityFinding): string | undefined {
	if (finding.rule.id === "A03-EVAL-INJECTION") {
		if (/\.[jt]sx?$/.test(finding.filePath)) { return "// If the input is JSON data:\nconst data = JSON.parse(input);"; }
		if (finding.filePath.endsWith(".py")) { return "# If the input is JSON data:\nimport json\ndata = json.loads(input)"; }
		if (finding.filePath.endsWith(".php")) { return "// If the input is JSON data:\n$data = json_decode($input, true, 512, JSON_THROW_ON_ERROR);"; }
	}
	if (finding.rule.id === "A03-XSS-INNERHTML" && /\.[jt]sx?$/.test(finding.filePath)) {
		return "// When displaying plain text:\nelement.textContent = userInput;";
	}
	return undefined;
}

export function findingDetailsHtml(finding: SecurityFinding): string {
	const example = findingExample(finding);
	const evidence = findingEvidence(finding);
	return `<div class="desc"><strong>Why it matters:</strong> ${escapeHtml(finding.rule.description)}</div>
		${finding.rule.framework && Object.prototype.hasOwnProperty.call(FRAMEWORK_LABELS, finding.rule.framework) ? `<div class="desc"><strong>Framework:</strong> ${FRAMEWORK_LABELS[finding.rule.framework]}</div>` : ""}
		<div class="desc"><strong>Confidence:</strong> ${evidence.confidence.toUpperCase()} · ${EVIDENCE_LABELS[evidence.method]} (evidence strength, not severity)</div>
		<div class="desc"><strong>Evidence:</strong> ${escapeHtml(evidence.summary)}</div>
		${evidence.references?.length ? `<div class="desc"><strong>Input references:</strong> ${evidence.references.map(reference => `<code>${escapeHtml(reference.text)}</code> (line ${reference.line + 1})`).join("; ")}</div>` : ""}
		<pre class="matched">${escapeHtml(finding.documentLevel ? finding.matchedText : (finding.reviewedSource ?? finding.matchedText).slice(0, 2000))}</pre>
		${example ? `<details><summary>Example alternative</summary><pre>${escapeHtml(example)}</pre></details>` : ""}`;
}
