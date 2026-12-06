/** Mask SQL comments without moving diagnostic offsets. Preserve quoted literals and identifiers. */
export function sqlCodeLines(text: string): string[] {
	let depth = 0;
	let quote = "";
	let lineComment = false;
	let result = "";
	for (let i = 0; i < text.length; i++) {
		const ch = text[i], next = text[i + 1];
		if (ch === "\n") { lineComment = false; result += ch; continue; }
		if (lineComment) { result += " "; continue; }
		if (depth) {
			if (ch === "/" && next === "*") { depth++; result += "  "; i++; }
			else if (ch === "*" && next === "/") { depth--; result += "  "; i++; }
			else { result += ch === "\r" ? ch : " "; }
			continue;
		}
		if (quote) {
			result += ch;
			if (ch === quote) {
				if (next === quote) { result += next; i++; }
				else { quote = ""; }
			}
			continue;
		}
		if (ch === "-" && next === "-" || ch === "#") { lineComment = true; result += " "; continue; }
		if (ch === "/" && next === "*") { depth = 1; result += "  "; i++; continue; }
		if (ch === "'" || ch === '"' || ch === "`") { quote = ch; }
		if (ch === "[") { quote = "]"; }
		result += ch;
	}
	return result.split(/\r?\n/);
}
