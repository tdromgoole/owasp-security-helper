import type { JavaScriptAnalysis, SyntaxMatch } from "./javascriptAnalysis";

export const PHP_SYNTAX_RULES = new Set(["PHP-ECHO-XSS", "PHP-SQL-INJECTION", "PHP-SQL-VARIABLE", "LARAVEL-BLADE-RAW", "SYMFONY-CSRF-DISABLED", "WORDPRESS-PREPARE-INTERPOLATION", "A08-DESERIALIZE-PHP"]);
// The parser is deliberately lazy: scanning other languages does not load it.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Node = any;
type Value = { input: boolean; html: boolean; numeric: boolean; sqlSafe: boolean; dynamic: boolean };
const empty = (): Value => ({ input: false, html: false, numeric: false, sqlSafe: true, dynamic: false });

/** Bounded, intraprocedural analysis. Unknown calls do not count as sanitizers. */
export function phpAnalysis(text: string, file: string): JavaScriptAnalysis | undefined {
	if (text.length > 1024 * 1024 || Buffer.byteLength(text, "utf8") > 1024 * 1024) { return undefined; }
	try {
		const Engine = require("php-parser");
		const parser = new Engine({ parser: { suppressErrors: false, extractDoc: true }, ast: { withPositions: true }, lexer: { short_tags: true } });
		const blade = /\.blade\.php$/i.test(file);
		// Preserve offsets when hiding Blade comments; expressions are handled separately below.
		let source = blade ? text.replace(/{{--[\s\S]*?--}}/g, value => value.replace(/[^\r\n]/g, " ")) : text;
		if (blade) { source = source.replace(/@php\b(?!\s*\()/g, "<?  ").replace(/@endphp\b/g, "?>     "); }
		const ast = blade || /<\?(?:php|=|\s)/i.test(source) ? parser.parseCode(source) : parser.parseEval(source);
		const matches: SyntaxMatch[] = [];
		const literals: Array<{ start: number; end: number }> = [];
		const masked = source.split("");
		const mask = (start: number, end: number) => { for (let i = start; i < end; i++) { if (masked[i] !== "\n" && masked[i] !== "\r") { masked[i] = " "; } } };
		const name = (node: Node): string => typeof node === "string" ? node.toLowerCase() : String(node?.name ?? node?.value ?? "").toLowerCase();
		const callName = (node: Node): string => node?.kind === "call" ? name(node.what?.offset ?? node.what) : "";
		const emit = (ruleId: string, node: Node) => { if (node.loc) { matches.push({ ruleId, start: node.loc.start.offset, end: node.loc.end.offset }); } };
		const value = (node: Node, env: Map<string, Value>): Value => {
			if (!node || typeof node !== "object") { return empty(); }
			if (node.kind === "variable") { return /^_(GET|POST|REQUEST|COOKIE|SERVER|FILES)$/.test(String(node.name)) ? { ...empty(), input: true, dynamic: true, sqlSafe: false } : env.get(String(node.name)) ?? { ...empty(), dynamic: true, sqlSafe: false }; }
			if (["string", "number", "boolean", "nullkeyword", "nowdoc"].includes(node.kind)) { return empty(); }
			const children = Object.entries(node).filter(([key]) => !["loc", "leadingComments", "trailingComments"].includes(key)).flatMap(([, item]) => Array.isArray(item) ? item : [item]).filter(item => item && typeof item === "object");
			const values = children.map(item => value(item, env));
			const result = { input: values.some(v => v.input), dynamic: values.some(v => v.dynamic), html: values.length > 0 && values.every(v => !v.dynamic || v.html || v.numeric), numeric: false, sqlSafe: values.every(v => v.sqlSafe) };
			const fn = callName(node);
			const globalCall = node.what?.kind === "name" ? fn.replace(/^\\/, "") : "";
			if (node.kind === "call") { result.dynamic = true; result.sqlSafe = false; result.html = false; }
			if (fn && (/^(request|filter_input|filter_input_array)$/.test(fn) || /^(input|query|request|get|all)$/.test(fn) && /request/i.test(source.slice(node.loc.start.offset, node.loc.end.offset)))) { result.input = result.dynamic = true; result.html = false; result.sqlSafe = false; }
			if (/^(htmlspecialchars|htmlentities|esc_html|esc_attr|e)$/.test(globalCall)) { result.html = true; }
			if (/^(intval|floatval|absint)$/.test(globalCall) || node.kind === "cast" && /^(int|float|double|bool|integer)$/.test(node.type)) { result.numeric = result.html = result.sqlSafe = true; }
			if (fn && !/^(htmlspecialchars|htmlentities|esc_html|esc_attr|e|intval|floatval|absint)$/.test(globalCall)) { result.html = false; }
			if (fn === "filter_var" || fn === "filter_input") {
				if ((node.arguments ?? []).some((arg: Node) => name(arg) === "filter_validate_int" || name(arg) === "filter_validate_float")) { result.numeric = result.html = result.sqlSafe = true; }
			}
			if (fn === "prepare" && node.what?.what?.kind === "variable" && node.what.what.name === "wpdb" && !value(node.arguments?.[0], env).dynamic) { result.sqlSafe = true; }
			return result;
		};
		const visit = (node: Node, env: Map<string, Value>): void => {
			if (!node || typeof node !== "object") { return; }
			if (Array.isArray(node)) { for (const item of node) { visit(item, env); } return; }
			if (node.kind === "inline") { mask(node.loc.start.offset, node.loc.end.offset); return; }
			if (["string", "nowdoc"].includes(node.kind) && node.loc) { literals.push({ start: node.loc.start.offset, end: node.loc.end.offset }); }
			if (/comment/.test(node.kind ?? "") && node.loc) { mask(node.loc.start.offset, node.loc.end.offset); return; }
			if (["function", "method", "closure", "arrowfunc"].includes(node.kind)) { env = new Map(); }
			if (["if", "while", "do", "for", "foreach", "switch", "try"].includes(node.kind)) {
				const paths = [new Map(env)];
				for (const [key, child] of Object.entries(node)) {
					if (["loc", "errors"].includes(key)) { continue; }
					const branch = new Map(env); visit(child, branch); paths.push(branch);
				}
				for (const key of new Set(paths.flatMap(path => [...path.keys()]))) {
					const states = paths.map(path => path.get(key) ?? { ...empty(), dynamic: true, sqlSafe: false });
					env.set(key, { input: states.some(v => v.input), dynamic: states.some(v => v.dynamic), html: states.every(v => v.html), numeric: states.every(v => v.numeric), sqlSafe: states.every(v => v.sqlSafe) });
				}

				return;
			}

			if (node.kind === "assign" && node.left?.kind === "variable") { env.set(String(node.left.name), value(node.operator === ".=" ? { kind: "bin", left: node.left, right: node.right } : node.right, env)); }
			if (node.kind === "echo" || node.kind === "print") {
				const v = value(node.expressions ?? node.arguments ?? node.expression ?? node.expr, env);
				if (v.input && !v.html && !v.numeric) { emit("PHP-ECHO-XSS", node); }
			}
			if (node.kind === "entry" && node.key?.value === "csrf_protection" && node.value?.kind === "boolean" && node.value.value === false) { emit("SYMFONY-CSRF-DISABLED", node); }
			if (node.kind === "call") {
				const fn = callName(node), args = node.arguments ?? [];
				if ((fn !== "exec" || node.what?.kind === "propertylookup") && /^(query|exec|mysqli_query|mysql_query|pg_query|queryraw|selectraw|whereraw|statement|executequery|executestatement)$/.test(fn)) {
					const arg = args[/^(mysqli_query|mysql_query|pg_query)$/.test(fn) && args.length > 1 ? 1 : 0];
					const v = value(arg, env);
					if (v.dynamic && !v.sqlSafe) { emit(v.input ? "PHP-SQL-INJECTION" : "PHP-SQL-VARIABLE", node); }
				}
				if (node.what?.kind === "name" && /^(system|exec|shell_exec|passthru|popen|proc_open)$/.test(fn) && value(args[0], env).input) { emit("PHP-TAINT-COMMAND", node); }
				if (node.what?.kind === "name" && /^(file_get_contents|fopen|readfile)$/.test(fn) && value(args[0], env).input) { emit("PHP-TAINT-FILE", node); }
				if (/^(unserialize)$/.test(fn) && value(args[0], env).input) { emit("A08-DESERIALIZE-PHP", node); }
				if (fn === "prepare" && node.what?.what?.name === "wpdb" && value(args[0], env).dynamic) { emit("WORDPRESS-PREPARE-INTERPOLATION", node); }
				if (fn === "withoutmiddleware" && /csrf/i.test(source.slice(node.loc.start.offset, node.loc.end.offset))) { emit("LARAVEL-CSRF-DISABLED", node); }
				if (fn === "wp_verify_nonce" && args.length === 0) { emit("WORDPRESS-NONCE-MISSING", node); }
			}
			for (const [key, child] of Object.entries(node)) { if (!["loc", "errors"].includes(key)) { visit(child, env); } }
		};
		visit(ast, new Map());
		for (const comment of ast.comments ?? []) { mask(comment.loc.start.offset, comment.loc.end.offset); }
		if (blade) {
			for (const match of source.matchAll(/{!!([\s\S]*?)!!}/g)) {
				let escaped = false;
				try {
					const expression = parser.parseEval(`echo ${match[1]};`).children[0];
					const checked = value(expression.expressions, new Map()); escaped = checked.html || checked.numeric;
				} catch { /* Keep a review finding for expressions the parser cannot establish as escaped. */ }
				if (!escaped) { matches.push({ ruleId: "LARAVEL-BLADE-RAW", start: match.index!, end: match.index! + match[0].length }); }
			}
		}
		return { matches, literals, codeLines: masked.join("").split(/\r?\n/), jsxCommentLines: [] };
	} catch { return undefined; }
}
