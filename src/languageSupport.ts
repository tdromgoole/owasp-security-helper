/** Shared language switches and discovery patterns. Settings apply to the workspace. */
export interface LanguageGroup {
	key: string;
	ids: string[];
	extensions: string[];
	special?: string;
	extensionIds?: Record<string, string>;
}

export const LANGUAGE_GROUPS: LanguageGroup[] = [
	{ key: "javascript", ids: ["javascript", "javascriptreact"], extensions: ["js", "jsx", "mjs", "cjs"] },
	{ key: "typescript", ids: ["typescript", "typescriptreact"], extensions: ["ts", "tsx", "mts", "cts"] },
	{ key: "python", ids: ["python"], extensions: ["py"] },
	{ key: "php", ids: ["php", "blade"], extensions: ["php", "phtml", "inc"] },
	{ key: "sql", ids: ["sql"], extensions: ["sql"] },
	{ key: "html", ids: ["html"], extensions: ["html", "htm", "xhtml"] },
	{ key: "css", ids: ["css", "scss", "sass", "less"], extensions: ["css", "scss", "sass", "less"], extensionIds: { scss: "scss", sass: "sass", less: "less" } },
	{ key: "shell", ids: ["shellscript", "fish", "bat"], extensions: ["sh", "bash", "zsh", "ksh", "fish", "bat", "cmd"], extensionIds: { fish: "fish", bat: "bat", cmd: "bat" } },
	{ key: "java", ids: ["java"], extensions: ["java"] },
	{ key: "csharp", ids: ["csharp"], extensions: ["cs", "csx"] },
	{ key: "powershell", ids: ["powershell"], extensions: ["ps1", "psm1", "psd1"] },
	{ key: "cpp", ids: ["cpp"], extensions: ["cpp", "cc", "cxx", "hpp", "hh", "hxx", "C"] },
	{ key: "c", ids: ["c"], extensions: ["c", "h"] },
	{ key: "rust", ids: ["rust"], extensions: ["rs"] },
	{ key: "go", ids: ["go"], extensions: ["go"] },
	{ key: "kotlin", ids: ["kotlin"], extensions: ["kt", "kts"] },
	{ key: "lua", ids: ["lua"], extensions: ["lua"] },
	{ key: "assembly", ids: ["asm", "nasm", "asm-intel-x86-generic"], extensions: ["asm", "s", "S", "nasm"], extensionIds: { nasm: "nasm" } },
	{ key: "swift", ids: ["swift"], extensions: ["swift"] },
	{ key: "ruby", ids: ["ruby"], extensions: ["rb", "rake", "gemspec"], special: "**/{Gemfile,Rakefile}" },
	{ key: "dart", ids: ["dart"], extensions: ["dart"] },
	{ key: "apache", ids: ["apacheconf"], extensions: ["conf"], special: "**/.htaccess" },
	{ key: "nginx", ids: ["nginx"], extensions: ["nginxconf"], special: "**/nginx.conf" },
	{ key: "iis", ids: ["xml"], extensions: ["config", "webconfig"] },
];

export interface LanguageConfiguration {
	get<T>(key: string, fallback: T): T;
	inspect?<T>(key: string): { globalValue?: T; workspaceValue?: T; workspaceFolderValue?: T } | undefined;
}

export function enabledLanguageGroups(config: LanguageConfiguration): typeof LANGUAGE_GROUPS {
	return LANGUAGE_GROUPS.filter(group => config.get<boolean>(`languages.${group.key}`, true));
}

export function isLanguageEnabled(language: string, config: LanguageConfiguration): boolean {
	const group = LANGUAGE_GROUPS.find(value => value.ids.includes(language));
	return group !== undefined && config.get<boolean>(`languages.${group.key}`, true);
}

export function workspaceScanGlobs(config: LanguageConfiguration): string[] {
	const groups = enabledLanguageGroups(config);
	const extensions = groups.flatMap(group => group.extensions);
	const globs = extensions.length ? [`**/*.{${extensions.join(",")}}`] : [];
	for (const group of groups) { if (group.special) { globs.push(group.special); } }
	return globs;
}

export function languageForPath(filePath: string): string {
	const originalName = filePath.replace(/\\/g, "/").split("/").pop() ?? "";
	const name = originalName.toLowerCase();
	if (originalName.endsWith(".C")) { return "cpp"; }
	if (name === "gemfile" || name === "rakefile") { return "ruby"; }
	if (name === "nginx.conf") { return "nginx"; }
	if (name === ".htaccess") { return "apacheconf"; }
	const extension = name.split(".").pop() ?? "";
	const group = LANGUAGE_GROUPS.find(value => value.extensions.includes(extension));
	if (extension === "jsx") { return "javascriptreact"; }
	if (extension === "tsx") { return "typescriptreact"; }
	return group?.extensionIds?.[extension] ?? group?.ids[0] ?? "plaintext";
}

export function dependencyScanGlob(config: LanguageConfiguration): string | undefined {
	const keys = new Set(enabledLanguageGroups(config).map(group => group.key));
	const patterns: string[] = [];
	if (keys.has("javascript") || keys.has("typescript")) { patterns.push("**/package.json"); }
	if (keys.has("python")) { patterns.push("**/requirements.txt", "**/poetry.lock", "**/Pipfile.lock"); }
	if (keys.has("php")) { patterns.push("**/composer.json"); }
	return patterns.length ? `{${patterns.join(",")}}` : undefined;
}

/** Normalize PHP templates and include files consistently in editor and worker scans. */
export function scanLanguage(languageId: string, filePath = ""): string {
	return languageId === "blade" || /\.(?:php|phtml|inc)$/i.test(filePath) ? "php" : languageId;
}
