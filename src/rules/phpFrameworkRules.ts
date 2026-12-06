import type { SecurityRule, FrameworkId } from "../types";

function rule(id: string, title: string, fixDescription: string, framework?: FrameworkId, patterns: RegExp[] = []): SecurityRule {
	return { id, title, description: title + ". Review input handling and deployment context.", category: "A03: Injection", severity: "warning", languages: ["php"], framework, patterns, fixDescription, reference: "https://owasp.org/Top10/A03_2021-Injection/" };
}
export const phpFrameworkRules: SecurityRule[] = [
	rule("PHP-TAINT-COMMAND", "Request input reaches a process execution call", "Avoid shell commands; use a fixed executable and allowlisted arguments."),
	rule("PHP-TAINT-FILE", "Request input reaches a file or URL read", "Allowlist destinations and resolve paths inside an approved directory."),
	rule("LARAVEL-BLADE-RAW", "Blade renders raw HTML", "Use escaped {{ }} output, or review a trusted HTML sanitizer.", "laravel", [/{!!.*?!!}/]),
	rule("LARAVEL-CSRF-DISABLED", "Laravel route explicitly disables CSRF middleware", "Keep CSRF protection on browser routes; review authentication for API routes.", "laravel"),
	rule("WORDPRESS-NONCE-MISSING", "WordPress nonce verification has no token", "Pass the request nonce and expected action; also check current_user_can().", "wordpress"),
	rule("SYMFONY-CSRF-DISABLED", "Symfony form explicitly disables CSRF protection", "Enable csrf_protection for forms that change state.", "symfony", [/['"]csrf_protection['"]\s*=>\s*false/i]),
	rule("WORDPRESS-PREPARE-INTERPOLATION", "WordPress prepare receives an interpolated query", "Use placeholders in a constant SQL string and pass values as separate arguments.", "wordpress", [/\$wpdb\s*->\s*prepare\s*\(\s*"[^"\n]*\$[a-z_]/i]),
];
