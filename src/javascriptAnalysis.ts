export interface SyntaxMatch { ruleId: string; start: number; end: number; inputReferences?: Array<{ text: string; start: number; end: number }>; }
export interface JavaScriptAnalysis {
	booleanFixes?: Array<{ ruleId: string; start: number; end: number }>;
	codeLines: string[];
	literals: Array<{ start: number; end: number }>;
	matches: SyntaxMatch[];
	jsxCommentLines: number[];
}

export const SYNTAX_RULES = new Set([
	"A03-EVAL-INJECTION", "A03-XSS-INNERHTML", "A03-SQL-INJECTION", "A03-COMMAND-INJECTION",
	"JS-DANGEROUS-INNER-HTML", "JS-SETTIMEOUT-STRING", "JS-SENSITIVE-STORAGE", "JS-CHILD-PROCESS-USER-INPUT",
	"REACT-IFRAME-SRCDOC", "REACT-CREATE-ELEMENT-HTML", "REDUX-SENSITIVE-PERSISTENCE", "REDUX-DEVTOOLS-ENABLED",
	"EXPRESS-SESSION-COOKIE-FLAGS", "EXPRESS-TRUST-PROXY",
]);
export const JAVASCRIPT_LANGUAGES = new Set(["javascript", "javascriptreact", "typescript", "typescriptreact"]);

const cache = new Map<string, { text: string; analysis: JavaScriptAnalysis }>();
let cachedCharacters = 0;
let warned = false;

/** The parser is loaded only for JS/TS. Bound retained source and use patterns above 1 MiB. */
export function javascriptAnalysis(text: string, language: string, file: string): JavaScriptAnalysis | undefined {
	if (!JAVASCRIPT_LANGUAGES.has(language) || text.length > 1024 * 1024 || Buffer.byteLength(text, "utf8") > 1024 * 1024) { return undefined; }
	const key = `${language}\0${file}`;
	const previous = cache.get(key);
	if (previous?.text === text) { cache.delete(key); cache.set(key, previous); return previous.analysis; }
	if (previous) { cachedCharacters -= previous.text.length; cache.delete(key); }
	try {
		// Keep the compiler in a separate packaged module so other languages do not load it.
		const parser = require("./javascriptSyntax") as typeof import("./javascriptSyntax");
		const analysis = parser.analyzeJavaScript(text, language);
		while (cache.size >= 8 || cachedCharacters + text.length > 2 * 1024 * 1024) {
			const oldest = cache.keys().next().value as string | undefined;
			if (oldest === undefined) { break; }
			cachedCharacters -= cache.get(oldest)!.text.length;
			cache.delete(oldest);
		}
		cache.set(key, { text, analysis }); cachedCharacters += text.length;
		return analysis;
	} catch {
		if (!warned) { console.warn("OWASP Helper: JavaScript syntax analysis unavailable; using bounded pattern checks."); warned = true; }
		return undefined;
	}
}
