import { createHash } from "crypto";

export function suppressionFingerprint(source: string): string {
	return createHash("sha256").update(source.trim()).digest("hex").slice(0, 16);
}

export function suppressionSource(text: string, line: number, documentLevel: boolean): string {
	if (!documentLevel) { return text.split(/\r?\n/)[line] ?? ""; }
	return text.split(/\r?\n/).filter(value => !/^\s*(?:\/\/|#|<!--)\s*owasp-ignore:/i.test(value)).join("\n");
}

export function buildSuppression(language: string, rule: string, source: string, reason: string): string {
	if (!reason.trim() || /[\r\n]|-->|<!--/.test(reason) || (language === "xml" && reason.includes("--"))) { throw new Error("Provide a single-line reason without XML comment markers."); }
	const body = `owasp-ignore: ${rule} @${suppressionFingerprint(source)} -- ${reason.trim()}`;
	if (language === "xml") { return `<!-- owasp-ignore: ${rule} @${suppressionFingerprint(source)} ; reason: ${reason.trim()} -->`; }
	return `${["python", "nginx", "apacheconf"].includes(language) ? "#" : "//"} ${body}`;
}

export function suppressionReason(comment: string, rule: string, source: string): string | undefined {
	const match = comment.trim().match(/^(?:\/\/|#|<!--)\s*owasp-ignore:\s*([A-Z0-9_-]+)(?:\s+@([a-f0-9]{16}))?\s*(?:(?:--|;\s*reason:)\s*(.*?))?\s*(?:-->)?$/i);
	if (!match || match[1].toUpperCase() !== rule.toUpperCase()) { return undefined; }
	if (match[2] && match[2] !== suppressionFingerprint(source)) { return undefined; }
	if (match[2] && !match[3]?.trim()) { return undefined; }
	return match[3]?.trim() || "(no justification provided)";
}
