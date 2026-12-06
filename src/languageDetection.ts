import { LANGUAGE_GROUPS, LanguageConfiguration, enabledLanguageGroups, languageForPath, workspaceScanGlobs } from "./languageSupport";

const manifestGroups: Record<string, string[]> = {
	"package.json": ["javascript"], "tsconfig.json": ["typescript"],
	"requirements.txt": ["python"], "pyproject.toml": ["python"], "poetry.lock": ["python"], "pipfile": ["python"],
	"composer.json": ["php"], "pom.xml": ["java"], "build.gradle.kts": ["kotlin"],
	"cargo.toml": ["rust"], "go.mod": ["go"], "gemfile": ["ruby"], "pubspec.yaml": ["dart"], "package.swift": ["swift"],
};

export function detectedLanguageGroups(paths: string[]): Set<string> {
	const detected = new Set<string>();
	for (const file of paths) {
		if (isInternalPath(file)) { continue; }
		const name = file.replace(/\\/g, "/").split("/").pop()?.toLowerCase() ?? "";
		for (const key of manifestGroups[name] ?? []) { detected.add(key); }
		const language = languageForPath(file);
		const group = LANGUAGE_GROUPS.find(value => value.ids.includes(language));
		if (group) { detected.add(group.key); }
		if (/\.csproj$/i.test(name)) { detected.add("csharp"); }
	}
	return detected;
}

function isInternalPath(file: string): boolean {
	return /(?:^|\/)(?:\.securityReport|\.git)\//i.test(file.replace(/\\/g, "/"));
}

export function isLanguageDetectionCandidate(file: string): boolean {
	return detectedLanguageGroups([file]).size > 0;
}

/** Explicit true/false overrides automatic selection; defaults do not rewrite user settings. */
export function detectedConfiguration(config: LanguageConfiguration, detected: Set<string>): LanguageConfiguration {
	return { get<T>(key: string, fallback: T): T {
		if (!key.startsWith("languages.") || !config.get("autoDetectLanguages", true)) { return config.get(key, fallback); }
		if (!config.get(key, true)) { return false as T; }
		const values = config.inspect?.<boolean>(key);
		const explicit = values?.workspaceFolderValue ?? values?.workspaceValue ?? values?.globalValue;
		return (explicit === true || detected.has(key.slice("languages.".length))) as T;
	} };
}

interface FileUri { fsPath: string; toString(): string; }
type FindFiles<T extends FileUri> = (include: string, exclude: string) => PromiseLike<T[]>;

/** Cache only the language selection, never file contents or findings. */
export class WorkspaceLanguageDetector<T extends FileUri = FileUri> {
	private cached?: { key: string; detected: Set<string> };
	private revision = 0;
	constructor(private readonly findFiles: FindFiles<T>) {}
	invalidate(): void { this.cached = undefined; this.revision++; }

	async discover(config: LanguageConfiguration, exclude: string): Promise<{ files: T[]; config: LanguageConfiguration; languages: string[] }> {
		const revision = this.revision;
		const enabled = enabledLanguageGroups(config);
		const auto = config.get("autoDetectLanguages", true);
		const key = JSON.stringify([exclude, enabled.map(group => [group.key, config.inspect?.<boolean>(`languages.${group.key}`)]), auto]);
		const cached = this.cached?.key === key ? this.cached.detected : undefined;
		const selection = auto && cached ? detectedConfiguration(config, cached) : config;
		const globs = workspaceScanGlobs(selection);
		if (auto && !cached && globs.length) {
			globs.push(`**/{${Object.keys(manifestGroups).filter(name => name !== "pipfile" && name !== "gemfile" && name !== "package.swift").join(",")},Pipfile,Gemfile,Package.swift,*.csproj}`);
		}
		const discovered = (await Promise.all(globs.map(glob => this.findFiles(glob, exclude)))).flat().filter(uri => !isInternalPath(uri.fsPath));
		const detected = cached ?? detectedLanguageGroups(discovered.map(uri => uri.fsPath));
		if (auto && revision === this.revision) { this.cached = { key, detected }; }
		const effective = auto ? detectedConfiguration(config, detected) : config;
		const groups = enabledLanguageGroups(effective);
		const ids = new Set(groups.flatMap(group => group.ids));
		const files = [...new Map(discovered.map(uri => [uri.toString(), uri])).values()]
			.filter(uri => ids.has(languageForPath(uri.fsPath)));
		return { files, config: effective, languages: groups.map(group => group.key) };
	}
}
