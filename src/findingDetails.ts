import { SecurityFinding } from "./types";
import { escapeHtml } from "./reportUtils";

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
	return `<div class="desc"><strong>Why it matters:</strong> ${escapeHtml(finding.rule.description)}</div>
		<div class="desc"><strong>Evidence:</strong> ${finding.documentLevel ? "Required configuration was not found in this file." : "A source pattern matched. Review how input reaches this code before treating it as a confirmed vulnerability."}</div>
		<pre class="matched">${escapeHtml(finding.documentLevel ? finding.matchedText : (finding.reviewedSource ?? finding.matchedText).slice(0, 2000))}</pre>
		${example ? `<details><summary>Example alternative</summary><pre>${escapeHtml(example)}</pre></details>` : ""}`;
}
