import type { FrameworkId, SecurityRule } from "./types";
import type { LanguageConfiguration } from "./languageSupport";

export const FRAMEWORK_LABELS: Record<FrameworkId, string> = {
	laravel: "Laravel", symfony: "Symfony", wordpress: "WordPress", react: "React / JSX", redux: "Redux", express: "Express", django: "Django", flask: "Flask", aspnet: "ASP.NET Core",
};
export const FRAMEWORK_IDS = Object.keys(FRAMEWORK_LABELS) as FrameworkId[];
export function frameworkSettings(config: LanguageConfiguration): Record<FrameworkId, boolean> {
	return Object.fromEntries(FRAMEWORK_IDS.map(id => [id, config.get<boolean>(`frameworks.${id}`, true)])) as Record<FrameworkId, boolean>;
}
export function frameworkRuleEnabled(rule: SecurityRule, text: string, config: LanguageConfiguration): boolean {
	if (rule.framework && !config.get<boolean>(`frameworks.${rule.framework}`, true)) { return false; }
	if (rule.requiresDocumentMatch) { rule.requiresDocumentMatch.lastIndex = 0; return rule.requiresDocumentMatch.test(text); }
	return true;
}
