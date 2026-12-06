import * as ts from "typescript";
import type { JavaScriptAnalysis, SyntaxMatch } from "./javascriptAnalysis";

/** Parse source only: no project configuration, imports, filesystem access, or execution. */
export function analyzeJavaScript(text: string, language: string): JavaScriptAnalysis {
	const kind = language === "typescriptreact" ? ts.ScriptKind.TSX : language === "javascriptreact" ? ts.ScriptKind.JSX
		: language === "typescript" ? ts.ScriptKind.TS : ts.ScriptKind.JS;
	const source = ts.createSourceFile("source", text, ts.ScriptTarget.Latest, true, kind);
	const matches: SyntaxMatch[] = [], literals: Array<{ start: number; end: number }> = [];
	const booleanFixes: NonNullable<JavaScriptAnalysis["booleanFixes"]> = [];
	const comments = new Map<number, number>();
	const jsxCommentLines: number[] = [];
	const imports = new Map<string, { module: string; name: string }>();
	const frameworkImports = new Map<string, { module: string; name: string }>();
	const recordImport = (name: string, binding: { module: string; name: string }, node: ts.Node): void => {
		imports.set(name, binding);
		if (ts.isImportDeclaration(node) && ts.isSourceFile(node.parent)
			|| ts.isVariableDeclaration(node) && ts.isVariableDeclarationList(node.parent)
			&& ts.isVariableStatement(node.parent.parent) && ts.isSourceFile(node.parent.parent.parent)) { frameworkImports.set(name, binding); }
	};
	const addComment = (start: number, end: number): void => { comments.set(start, end); };
	const add = (ruleId: string, node: ts.Node, values: readonly ts.Node[] = [], linked?: ts.Node): void => {
		const references: NonNullable<SyntaxMatch["inputReferences"]> = [];
		const inspect = (part: ts.Node): void => {
			if (references.length >= 8 || ts.isStringLiteralLike(part) || ts.isRegularExpressionLiteral(part) || ts.isTypeNode(part)
				|| ts.isArrowFunction(part) || ts.isFunctionExpression(part)) { return; }
			if (ts.isIdentifier(part) && (ts.isPropertyAccessExpression(part.parent) && part.parent.name === part
				|| ts.isPropertyAssignment(part.parent) && part.parent.name === part)) { return; }
			if (ts.isPropertyAccessExpression(part) || ts.isElementAccessExpression(part) || ts.isIdentifier(part)) {
				if (/^(?:req|request|params|body|query)(?:\.|$)/.test(path(part as ts.Expression))) {
					const start = part.getStart(source), end = part.end;
					if (!references.some(reference => reference.start === start && reference.end === end)) {
						references.push({ text: part.getText(source).slice(0, 160), start, end });
					}
					return;
				}
			}
			ts.forEachChild(part, inspect);
		};
		for (const value of values) { inspect(value); }
		matches.push({ ruleId, start: Math.min(node.getStart(source), linked?.getStart(source) ?? node.getStart(source)),
			end: Math.max(node.end, linked?.end ?? node.end), ...(references.length ? { inputReferences: references } : {}) });
	};
	const unwrap = (node: ts.Expression): ts.Expression => {
		while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isTypeAssertionExpression(node)
			|| ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node)) { node = node.expression; }
		return node;
	};
	const staticText = (node: ts.Expression | undefined): string | undefined => {
		if (!node) { return undefined; }
		node = unwrap(node);
		return ts.isStringLiteralLike(node) ? node.text : undefined;
	};
	const dynamicString = (node: ts.Expression): boolean => {
		node = unwrap(node);
		return ts.isTemplateExpression(node) || ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken;
	};
	const propertyName = (node: ts.Node): string => {
		if (ts.isIdentifier(node) || ts.isStringLiteralLike(node)) { return node.text; }
		return node.getText(source);
	};
	const path = (node: ts.Expression): string => {
		node = unwrap(node);
		if (ts.isIdentifier(node)) { return node.text; }
		if (ts.isPropertyAccessExpression(node)) { return `${path(node.expression)}.${node.name.text}`; }
		if (ts.isElementAccessExpression(node)) { return `${path(node.expression)}.${staticText(node.argumentExpression) ?? "?"}`; }
		return "";
	};
	const userInput = (node: ts.Expression): boolean => {
		let found = false;
		const inspect = (part: ts.Node): void => {
			if (ts.isStringLiteralLike(part) || ts.isRegularExpressionLiteral(part)) { return; }
			if (ts.isIdentifier(part) && /^(?:req|request|params|body|query)$/.test(part.text)
				&& !(ts.isPropertyAccessExpression(part.parent) && part.parent.name === part)) { found = true; }
			if (!found) { ts.forEachChild(part, inspect); }
		};
		inspect(node); return found;
	};
	const childProcess = (node: ts.Expression): string | undefined => {
		const name = path(node), parts = name.split(".");
		const binding = imports.get(parts[0]);
		if (binding && /^(?:node:)?child_process$/.test(binding.module)) { return binding.name === "*" ? parts[1] : binding.name; }
		if (binding) { return undefined; }
		if (parts.length === 1 || parts[0] === "child_process") { return parts[parts.length - 1]; }
		return undefined;
	};

	// Resolve direct imports and require bindings without loading the imported package.
	const collect = (node: ts.Node): void => {
		if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && !node.importClause?.isTypeOnly) {
			const module = node.moduleSpecifier.text, clause = node.importClause;
			if (clause?.name) { recordImport(clause.name.text, { module, name: "*" }, node); }
			if (clause?.namedBindings && ts.isNamespaceImport(clause.namedBindings)) { recordImport(clause.namedBindings.name.text, { module, name: "*" }, node); }
			if (clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
				for (const element of clause.namedBindings.elements) {
					if (!element.isTypeOnly) { recordImport(element.name.text, { module, name: element.propertyName?.text ?? element.name.text }, node); }
				}
			}
		}
		if (ts.isVariableDeclaration(node) && node.initializer && ts.isCallExpression(node.initializer)
			&& path(node.initializer.expression) === "require") {
			const module = staticText(node.initializer.arguments[0]);
			if (module && ts.isIdentifier(node.name)) { recordImport(node.name.text, { module, name: "*" }, node); }
			if (module && ts.isObjectBindingPattern(node.name)) {
				for (const element of node.name.elements) {
					if (ts.isIdentifier(element.name)) { recordImport(element.name.text, { module, name: element.propertyName ? propertyName(element.propertyName) : element.name.text }, node); }
				}
			}
		}
		ts.forEachChild(node, collect);
	};
	collect(source);
	const objects = new Map<string, ts.ObjectLiteralExpression>();
	const expressApps = new Set<string>();
	const binds = (name: ts.BindingName, expected: string): boolean => ts.isIdentifier(name) ? name.text === expected
		: name.elements.some(element => ts.isBindingElement(element) && binds(element.name, expected));
	const shadowed = (name: string, site: ts.Node): boolean => {
		for (let scope = site.parent; scope && !ts.isSourceFile(scope); scope = scope.parent) {
			if (ts.isFunctionLike(scope) && scope.parameters.some(parameter => binds(parameter.name, name))) { return true; }
			if (ts.isCatchClause(scope) && scope.variableDeclaration && binds(scope.variableDeclaration.name, name)) { return true; }
			if (ts.isBlock(scope) && scope.statements.some(statement => ts.isVariableStatement(statement)
				? statement.declarationList.declarations.some(declaration => binds(declaration.name, name))
				: (ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement)) && statement.name?.text === name)) { return true; }
		}
		return false;
	};
	const importedCall = (expression: ts.Expression, module: string, member?: string): boolean => {
		const parts = path(expression).split("."), binding = frameworkImports.get(parts[0]);
		if (!binding || binding.module !== module || shadowed(parts[0], expression)) { return false; }
		if (member) { return binding.name === member && parts.length === 1 || binding.name === "*" && parts.length === 2 && parts[1] === member; }
		return (binding.name === "*" || binding.name === "default") && (parts.length === 1 || parts.length === 2 && parts[1] === "default");
	};
	// Resolve one top-level const object only; never evaluate project imports or arbitrary expressions.
	for (const statement of source.statements) {
		if (!ts.isVariableStatement(statement)) { continue; }
		for (const declaration of statement.declarationList.declarations) {
			if (!ts.isIdentifier(declaration.name) || !declaration.initializer) { continue; }
			const value = unwrap(declaration.initializer);
			if (ts.isObjectLiteralExpression(value) && statement.declarationList.flags & ts.NodeFlags.Const) { objects.set(declaration.name.text, value); }
			if (ts.isCallExpression(value) && importedCall(value.expression, "express")) { expressApps.add(declaration.name.text); }
		}
	}
	const optionsObject = (value: ts.Expression | undefined): ts.ObjectLiteralExpression | undefined => {
		if (!value) { return undefined; }
		value = unwrap(value);
		return ts.isObjectLiteralExpression(value) ? value : ts.isIdentifier(value) && !shadowed(value.text, value) ? objects.get(value.text) : undefined;
	};
	const option = (object: ts.ObjectLiteralExpression | undefined, name: string): ts.Expression | undefined => {
		if (!object) { return undefined; }
		for (const property of [...object.properties].reverse()) {
			if (ts.isSpreadAssignment(property)) { return undefined; }
			if (property.name && ts.isComputedPropertyName(property.name) && staticText(property.name.expression) === undefined) { return undefined; }
			const key = property.name && ts.isComputedPropertyName(property.name) ? staticText(property.name.expression) : property.name && propertyName(property.name);
			if (key === name) { return ts.isPropertyAssignment(property) ? unwrap(property.initializer) : undefined; }
		}
		return undefined;
	};
	const literalArray = (value: ts.Expression | undefined): string[] => value && ts.isArrayLiteralExpression(value)
		? value.elements.map(element => staticText(element)).filter((item): item is string => item !== undefined) : [];
	const jsxAttribute = (attributes: ts.JsxAttributes, name: string): ts.JsxAttribute | undefined => {
		for (const property of [...attributes.properties].reverse()) {
			if (ts.isJsxSpreadAttribute(property)) { return undefined; }
			if (propertyName(property.name) === name) { return property; }
		}
		return undefined;
	};
	const jsxValue = (attribute: ts.JsxAttribute | undefined): ts.Expression | undefined => {
		const value = attribute?.initializer;
		return value && ts.isJsxExpression(value) ? value.expression : value && ts.isStringLiteral(value) ? value : undefined;
	};
	const visit = (node: ts.Node): void => {
		if ((ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node) || ts.isJsxFragment(node) || ts.isJsxExpression(node))
			&& (ts.isJsxElement(node.parent) || ts.isJsxFragment(node.parent))) {
			const start = node.getStart(source), position = source.getLineAndCharacterOfPosition(start);
			const lineStart = start - position.character;
			if (!text.slice(lineStart, start).trim()) { jsxCommentLines.push(position.line); }
		}
		ts.forEachLeadingCommentRange(text, node.pos, addComment);
		ts.forEachTrailingCommentRange(text, node.end, addComment);
		if (ts.isStringLiteralLike(node) || ts.isRegularExpressionLiteral(node) || ts.isJsxText(node)
			|| node.kind === ts.SyntaxKind.TemplateHead || node.kind === ts.SyntaxKind.TemplateMiddle || node.kind === ts.SyntaxKind.TemplateTail) {
			literals.push({ start: node.getStart(source), end: node.end });
		}
		if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
			const name = path(node.expression), args = node.arguments ?? [], first = args[0];
			const options = optionsObject(first);
			if (importedCall(node.expression, "@reduxjs/toolkit", "configureStore") && option(options, "devTools")?.kind === ts.SyntaxKind.TrueKeyword) {
				add("REDUX-DEVTOOLS-ENABLED", node, [], options);
			}
			if (importedCall(node.expression, "redux-persist", "persistReducer") && options) {
				const blocked = new Set(literalArray(option(options, "blacklist")));
				if (literalArray(option(options, "whitelist")).some(key => /^(?:auth|authentication|token|tokens|accessToken|refreshToken|password|secret|credentials|session)$/i.test(key) && !blocked.has(key))) {
					add("REDUX-SENSITIVE-PERSISTENCE", node, [], options);
				}
			}
			if (importedCall(node.expression, "express-session")) {
				const cookie = option(options, "cookie");
				if (cookie && ts.isObjectLiteralExpression(cookie) && ["secure", "httpOnly"].some(key => option(cookie, key)?.kind === ts.SyntaxKind.FalseKeyword)) {
					add("EXPRESS-SESSION-COOKIE-FLAGS", node, [], options);
				}
			}
			const parts = name.split(".");
			if (parts.length === 2 && expressApps.has(parts[0]) && !shadowed(parts[0], node) && parts[1] === "set" && staticText(first) === "trust proxy" && args[1]?.kind === ts.SyntaxKind.TrueKeyword) {
				add("EXPRESS-TRUST-PROXY", node);
			}
			if (importedCall(node.expression, "react", "createElement") && staticText(first) !== undefined) {
				const props = optionsObject(args[1]), rawHtml = option(props, "dangerouslySetInnerHTML");
				const html = rawHtml && ts.isObjectLiteralExpression(rawHtml) ? option(rawHtml, "__html") : undefined;
				if (html && staticText(html) === undefined) { add("REACT-CREATE-ELEMENT-HTML", node, [html], props); }
			}
			if (name === "eval" || name === "globalThis.eval" || name === "window.eval" || name === "Function" || name === "globalThis.Function") {
				add("A03-EVAL-INJECTION", node, args.length ? [name.endsWith("Function") ? args[args.length - 1] : args[0]] : []);
			}
			if (name === "document.write" || name === "document.writeln") { add("A03-XSS-INNERHTML", node, args); }
			if (/^(?:(?:window|globalThis)\.)?set(?:Timeout|Interval)$/.test(name) && first
				&& (staticText(first) !== undefined || dynamicString(first))) { add("JS-SETTIMEOUT-STRING", node, [first]); }
			if (/^(?:(?:window|globalThis)\.)?(?:localStorage|sessionStorage)\.setItem$/.test(name)
				&& /^(?:token|auth|jwt|password|passwd|secret|user_?id|session|credential)/i.test(staticText(first) ?? "")) {
				add("JS-SENSITIVE-STORAGE", node, args[1] ? [args[1]] : []);
			}
			if (first && /(?:^|\.)(?:query|execute|exec|raw)$/.test(name) && dynamicString(first) && userInput(first)) { add("A03-SQL-INJECTION", node, [first]); }
			const command = childProcess(node.expression);
			if (first && command && /^(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)$/.test(command)) {
				const shell = command === "exec" || command === "execSync" || args.some(arg => ts.isObjectLiteralExpression(arg)
					&& arg.properties.some(prop => ts.isPropertyAssignment(prop) && propertyName(prop.name) === "shell" && prop.initializer.kind === ts.SyntaxKind.TrueKeyword));
				if (userInput(first) || shell && args.some(arg => userInput(arg)) || shell && dynamicString(first)) { add("A03-COMMAND-INJECTION", node, shell ? args : [first]); }
				if (userInput(first) || shell && args.some(arg => userInput(arg))) { add("JS-CHILD-PROCESS-USER-INPUT", node, shell ? args : [first]); }
			}
		}
		if ((ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) && node.tagName.getText(source) === "iframe") {
			const html = jsxValue(jsxAttribute(node.attributes, "srcDoc")), sandbox = staticText(jsxValue(jsxAttribute(node.attributes, "sandbox")));
			if (html && staticText(html) === undefined && (sandbox === undefined || sandbox.split(/\s+/).includes("allow-scripts"))) {
				add("REACT-IFRAME-SRCDOC", node, [html]);
			}
		}
		if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
			&& /\.(?:innerHTML|outerHTML)$/.test(path(node.left)) && !(staticText(node.right)?.startsWith("<"))) {
			add("A03-XSS-INNERHTML", node, [node.right]);
		}
		if (ts.isJsxAttribute(node) && propertyName(node.name) === "dangerouslySetInnerHTML" && node.initializer
			&& ts.isJsxExpression(node.initializer) && node.initializer.expression) {
			const value = unwrap(node.initializer.expression);
			const html = ts.isObjectLiteralExpression(value) ? value.properties.find(prop => ts.isPropertyAssignment(prop) && propertyName(prop.name) === "__html") : undefined;
			if (!html || !ts.isPropertyAssignment(html) || staticText(html.initializer) === undefined) {
				// Anchor on the opening tag so a suppression is inserted before the tag, never between JSX attributes.
				add("JS-DANGEROUS-INNER-HTML", node.parent.parent, [html && ts.isPropertyAssignment(html) ? html.initializer : value]);
			}
		}
		if (ts.isPropertyAssignment(node) && ts.isObjectLiteralExpression(node.parent)
			&& ts.isIdentifier(node.name) && node.name.text === "rejectUnauthorized"
			&& node.initializer.kind === ts.SyntaxKind.FalseKeyword
			&& option(node.parent, "rejectUnauthorized") === node.initializer) {
			booleanFixes.push({ ruleId: "GEN-TLS-REJECT-DISABLED", start: node.initializer.getStart(source), end: node.initializer.end });
		}
		ts.forEachChild(node, visit);
	};
	visit(source);
	ts.forEachLeadingCommentRange(text, 0, addComment);
	let position = 0;
	const pieces: string[] = [];
	for (const [start, end] of [...comments].sort((a, b) => a[0] - b[0])) {
		if (start < position) { continue; }
		pieces.push(text.slice(position, start), text.slice(start, end).replace(/[^\r\n]/g, " ")); position = end;
	}
	pieces.push(text.slice(position));
	const parseErrors = (source as ts.SourceFile & { parseDiagnostics?: readonly unknown[] }).parseDiagnostics;
	return { codeLines: pieces.join("").split(/\r?\n/), literals: literals.sort((a, b) => a.start - b.start), matches, jsxCommentLines,
		booleanFixes: parseErrors?.length ? [] : booleanFixes };
}
