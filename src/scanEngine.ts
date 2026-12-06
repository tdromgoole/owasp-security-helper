import { phpAnalysis, PHP_SYNTAX_RULES } from "./phpAnalysis";
import { sqlCodeLines } from "./sqlText";
import { javascriptAnalysis, SYNTAX_RULES } from "./javascriptAnalysis";
import { suppressionReason, suppressionSource } from "./suppressions";
import { ALL_RULES } from "./rules";
import { SecurityFinding, SecurityRule, Severity } from "./types";
import { isLanguageEnabled, scanLanguage, LanguageConfiguration } from "./languageSupport";
import { findingEvidence, patternEvidence, syntaxEvidence } from "./findingEvidence";
import { frameworkRuleEnabled } from "./frameworkSupport";

export interface ScanDocument {
	languageId: string;
	uri: { fsPath: string };
	lineCount: number;
	lineAt(line: number): { text: string };
	getText(): string;
}
const ruleIndexes = new WeakMap<SecurityRule[], Map<string, SecurityRule[]>>();
const globalPatterns = new WeakMap<RegExp, RegExp>();

/** Severity order for threshold filtering */
const SEVERITY_ORDER: Record<Severity, number> = {
	critical: 0,
	warning: 1,
	info: 2,
};

function meetsThreshold(ruleSeverity: Severity, threshold: string): boolean {
	if (threshold === "all") {
		return true;
	}
	if (!(threshold in SEVERITY_ORDER)) {
		// Unknown config value — default to showing everything
		return true;
	}
	return (
		SEVERITY_ORDER[ruleSeverity] <= SEVERITY_ORDER[threshold as Severity]
	);
}

/**
	* Returns the justification text if the line preceding `lineIdx` contains
	* an `owasp-ignore: RULE-ID -- reason` comment suppressing `ruleId`.
	* Supports `//`, `#`, `--` (SQL), and XML comment styles.
	*/
function getIgnoreJustification(
	document: ScanDocument,
	lineIdx: number,
	ruleId: string,
	source: string,
	documentLevel = false,
): string | undefined {
	const candidates: number[] = [];
	if (documentLevel) {
		for (let index = 0; index < Math.min(document.lineCount, 20); index++) { candidates.push(index); }
	} else {
		// Multiple reviewed rules can be suppressed above the same source line.
		for (let index = lineIdx - 1; index >= 0; index--) {
			if (!/^\s*(?:\/\/|#|--|<!--|\{?\/\*|;|REM\s)\s*owasp-ignore:/i.test(document.lineAt(index).text)) { break; }
			candidates.push(index);
		}
	}
	for (const index of candidates) {
		const reason = suppressionReason(document.lineAt(index).text, ruleId, source);
		if (reason) { return reason; }
	}
	return undefined;
}

/**
	* Scans a single TextDocument and returns all SecurityFindings.
	*/
export function scanDocumentWithConfiguration(document: ScanDocument, config: LanguageConfiguration, rules: SecurityRule[] = ALL_RULES): SecurityFinding[] {
	const langId = scanLanguage(document.languageId, document.uri?.fsPath);
	if (!isLanguageEnabled(langId, config)) {
		return [];
	}

	const severityThreshold: string = config.get("severity", "all");
	const ignoredRules: string[] = config.get("ignoredRules", []);
	const ignoredSet = new Set<string>(ignoredRules);

	// Cache applicability once per language; never evaluate unrelated rule patterns.
	let rulesByLanguage = ruleIndexes.get(rules);
	if (!rulesByLanguage) { rulesByLanguage = new Map(); ruleIndexes.set(rules, rulesByLanguage); }
	let languageRules = rulesByLanguage.get(langId);
	if (!languageRules) {
		languageRules = rules.filter(rule => !rule.languages.length || rule.languages.includes(langId));
		rulesByLanguage.set(langId, languageRules);
	}
	const findings: SecurityFinding[] = [];
	const lineCount = document.lineCount;
	const filePath = document.uri.fsPath;
	const fullText = document.getText();
	languageRules = languageRules.filter(rule => frameworkRuleEnabled(rule, fullText, config));
	const sqlLines = langId === "sql" ? sqlCodeLines(fullText) : undefined;
	const php = langId === "php" ? phpAnalysis(fullText, filePath) : undefined;
	const syntax = php ?? (config.get("javascriptAnalysis", "syntax") === "syntax" ? javascriptAnalysis(fullText, langId, filePath) : undefined);
	const lineOffsets = [0];
	if (syntax) { for (let index = 0; index < fullText.length; index++) { if (fullText[index] === "\n") { lineOffsets.push(index + 1); } } }
	const positionAt = (offset: number): { line: number; character: number } => {
		let low = 0, high = lineOffsets.length - 1;
		while (low < high) { const mid = Math.ceil((low + high) / 2); if (lineOffsets[mid] <= offset) { low = mid; } else { high = mid - 1; } }
		return { line: low, character: offset - lineOffsets[low] };
	};
	const syntaxSeen = new Set<string>();
	const literalFixes = new Map<string, Array<{ startChar: number; endChar: number }>>();
	for (const fix of syntax?.booleanFixes ?? []) {
		const start = positionAt(fix.start), end = positionAt(fix.end);
		if (start.line !== end.line) { continue; }
		const key = `${fix.ruleId}\0${start.line}`;
		const values = literalFixes.get(key) ?? [];
		values.push({ startChar: start.character, endChar: end.character }); literalFixes.set(key, values);
	}
	if (syntax) {
		const ruleMap = new Map(languageRules.map(rule => [rule.id, rule]));
		for (const match of syntax.matches) {
			const rule = ruleMap.get(match.ruleId);
			if (!rule || ignoredSet.has(rule.id) || !meetsThreshold(rule.severity, severityThreshold)) { continue; }
			const start = positionAt(match.start), end = positionAt(match.end);
			const key = `${rule.id}\0${start.line}`;
			if (start.character >= 2000 || syntaxSeen.has(key)) { continue; }
			syntaxSeen.add(key);
			const endChar = Math.min(end.character, 2000);
			const source = suppressionSource(fullText, start.line, false, end.line);
			findings.push({ rule, line: start.line, startChar: start.character, endChar, endLine: end.line,
				evidence: syntaxEvidence(rule.id, (match.inputReferences ?? []).map(reference => {
					const begin = positionAt(reference.start), finish = positionAt(reference.end);
					return { text: reference.text, line: begin.line, startChar: begin.character, endLine: finish.line, endChar: finish.character };
				})),
				matchedText: fullText.slice(match.start, lineOffsets[end.line] + endChar), reviewedSource: source, filePath,
				justification: getIgnoreJustification(document, start.line, rule.id, source) });
		}
	}

	for (const rule of languageRules) {
		if (syntax && (php ? PHP_SYNTAX_RULES : SYNTAX_RULES).has(rule.id)) { continue; }
		if (ignoredSet.has(rule.id)) {
			continue;
		}
		if (!meetsThreshold(rule.severity, severityThreshold)) {
			continue;
		}
		if (rule.languages.length > 0 && !rule.languages.includes(langId)) {
			continue;
		}

		// Credential and policy checks intentionally inspect literal content and comments.
		const contentRule = rule.id.startsWith("CSP-") || ["A02-HARDCODED-SECRET", "GEN-HTTP-URL", "GEN-HARDCODED-CLOUD-KEY", "GEN-SENSITIVE-COMMENT"].includes(rule.id);
		for (let lineIdx = 0; lineIdx < lineCount; lineIdx++) {
			const rawLine = document.lineAt(lineIdx).text;

			// Truncate lines that are too long to come from hand-written code.
			// Regex patterns with .* have O(n²) backtracking on long lines and
			// will freeze the extension host (e.g. inlined data URIs, minified blobs).
			// Truncating (rather than skipping) preserves partial coverage of
			// minified files included by the Full Scan.
			const lineText =
				(sqlLines?.[lineIdx] ?? (!contentRule ? syntax?.codeLines[lineIdx] : undefined) ?? rawLine).slice(0, 2000);

			for (const pattern of rule.patterns) {
				let matcher = pattern;
				if (syntax && !contentRule) {
					let global = globalPatterns.get(pattern);
					if (!global) { global = new RegExp(pattern.source, pattern.flags.replace(/[gy]/g, "") + "g"); globalPatterns.set(pattern, global); }
					matcher = global;
				}
				// Reset lastIndex for global regexes
				matcher.lastIndex = 0;
				let match = matcher.exec(lineText);
				while (match && syntax && !contentRule && syntax.literals.some(range => lineOffsets[lineIdx] + match!.index >= range.start && lineOffsets[lineIdx] + match!.index < range.end)) {
					if (!match[0].length) { matcher.lastIndex++; }
					match = matcher.exec(lineText);
				}
				if (match) {
					const startChar = match.index ?? lineText.indexOf(match[0]);
					const endChar = startChar + match[0].length;
					const justification = getIgnoreJustification(
						document,
						lineIdx,
						rule.id,
						rawLine,
					);
					findings.push({
						...(() => {
							const candidates = (literalFixes.get(`${rule.id}\0${lineIdx}`) ?? [])
								.filter(fix => fix.startChar >= startChar && fix.endChar <= endChar);
							if (candidates.length !== 1) { return {}; }
							const candidate = candidates[0];
							return { suggestedFix: { title: "Enable TLS certificate verification (review CA configuration)", line: lineIdx,
								startChar: candidate.startChar, endChar: candidate.endChar,
								originalText: "false", replacement: "true" } };
						})(),
						evidence: patternEvidence(),
						rule,
						line: lineIdx,
						startChar,
						endChar,
						matchedText: match[0],
						reviewedSource: rawLine,
						filePath,
						justification,
					});
					break; // one finding per rule per line is enough
				}
			}
		}
	}

	// ── Document-level checks (e.g. missing required security headers) ─────────
	// These fire when a required pattern is absent from the full document text.
	// Findings are placed at line 0 and can be suppressed with an owasp-ignore
	// comment on the first line of the file.
	const fileBaseName = filePath.split(/[/\\]/).pop() ?? "";
	for (const rule of languageRules) {
		if (!rule.documentMustMatch) {
			continue;
		}
		if (ignoredSet.has(rule.id)) {
			continue;
		}
		if (!meetsThreshold(rule.severity, severityThreshold)) {
			continue;
		}
		if (rule.languages.length > 0 && !rule.languages.includes(langId)) {
			continue;
		}
		// fileNamePattern restricts rules to specific file names (e.g. web.config).
		// Apache and nginx configuration names must not be restricted by an
		// IIS web.config filename filter.
		if (
			rule.fileNamePattern &&
			langId !== "apacheconf" &&
			langId !== "nginx" &&
			!rule.fileNamePattern.test(fileBaseName)
		) {
			continue;
		}
		rule.documentMustMatch.lastIndex = 0;
		if (!rule.documentMustMatch.test(fullText)) {
			const justification = getIgnoreJustification(document, 0, rule.id, suppressionSource(fullText, 0, true), true);
			findings.push({
				evidence: patternEvidence(true),
				rule,
				line: 0,
				startChar: 0,
				endChar: 0,
				matchedText: "(header not found in this file)",
				reviewedSource: suppressionSource(fullText, 0, true),
				documentLevel: true,
				filePath,
				justification,
			});
		}
	}

	return config.get<string>("minimumConfidence", "all") === "medium" ? findings.filter(finding => findingEvidence(finding).confidence === "medium") : findings;
}

