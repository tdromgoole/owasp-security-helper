import { createHash } from "crypto";

export function suppressionFingerprint(source: string): string {
	return createHash("sha256").update(source.trim()).digest("hex").slice(0, 16);
}

export function suppressionSource(text: string, line: number, documentLevel: boolean, endLine = line): string {
	if (!documentLevel) { return text.split(/\r?\n/).slice(line, endLine + 1).join("\n"); }
	return text.split(/\r?\n/).filter(value => !/^\s*(?:\/\/|#|--|<!--|\{?\/\*|;|REM\s)\s*owasp-ignore:/i.test(value)).join("\n");
}

export function validateSuppressionReason(language: string, reason: string): string | undefined {
	if (!reason.trim() || /[\r\n\u2028\u2029]|-->|<!--/.test(reason)
		|| (["xml", "html"].includes(language) && reason.includes("--"))
		|| (["css", "scss", "less", "jsx"].includes(language) && /\/\*|\*\//.test(reason))) {
		return "Provide a single-line reason without comment delimiters.";
	}
	// cmd.exe processes operators and variable expansion even on REM lines.
	if (language === "bat" && /[&|<>^%!()]/.test(reason)) {
		return "Provide a reason without batch command operators or variable expansion characters.";
	}
	return undefined;
}

export function buildSuppression(language: string, rule: string, source: string, reason: string): string {
	const invalid = validateSuppressionReason(language, reason);
	if (invalid) { throw new Error(invalid); }
	const body = `owasp-ignore: ${rule} @${suppressionFingerprint(source)} -- ${reason.trim()}`;
	if (language === "jsx") { return `{/* ${body} */}`; }
	if (["xml", "html"].includes(language)) { return `<!-- owasp-ignore: ${rule} @${suppressionFingerprint(source)} ; reason: ${reason.trim()} -->`; }
	if (["css", "scss", "less"].includes(language)) { return `/* ${body} */`; }
	if (["asm", "nasm", "asm-intel-x86-generic"].includes(language)) { return `; ${body}`; }
	if (language === "bat") { return `REM ${body}`; }
	return `${["sql", "lua"].includes(language) ? "--" : ["python", "nginx", "apacheconf", "shellscript", "fish", "powershell", "ruby"].includes(language) ? "#" : "//"} ${body}`;
}

export function suppressionReason(comment: string, rule: string, source: string): string | undefined {
	const match = comment.trim().match(/^(?:\/\/|#|--|<!--|\{?\/\*|;|REM\s)\s*owasp-ignore:\s*([A-Z0-9_-]+)(?:\s+@([a-f0-9]{16}))?\s*(?:(?:--|;\s*reason:)\s*(.*?))?\s*(?:-->|\*\/\}?)?$/i);
	if (!match || match[1].toUpperCase() !== rule.toUpperCase()) { return undefined; }
	if (match[2] && match[2] !== suppressionFingerprint(source)) { return undefined; }
	if (match[2] && !match[3]?.trim()) { return undefined; }
	return match[3]?.trim() || "(no justification provided)";
}
