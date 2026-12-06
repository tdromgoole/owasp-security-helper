import type { FrameworkId, SecurityRule, Severity } from "../types";

const js = ["javascript", "javascriptreact", "typescript", "typescriptreact"];
const django = /\b(?:from|import)\s+django\b|^\s*(?:INSTALLED_APPS|MIDDLEWARE|ROOT_URLCONF)\s*=/m;
const flask = /\b(?:from|import)\s+flask\b/;
const aspnet = /\busing\s+Microsoft\.AspNetCore\b|\bWebApplication\.CreateBuilder\s*\(/;

function rule(id: string, framework: FrameworkId, title: string, description: string, fixDescription: string,
	reference: string, languages = js, patterns: RegExp[] = [], requiresDocumentMatch?: RegExp, severity: Severity = "warning"): SecurityRule {
	return { id, framework, title, description, fixDescription, reference, languages, patterns, requiresDocumentMatch, severity, category: "Framework Security" };
}

/** Empty patterns mark JS/TS checks implemented by the syntax analyzer, not line regex fallbacks. */
export const frameworkRules: SecurityRule[] = [
	rule("REACT-IFRAME-SRCDOC", "react", "Dynamic iframe srcDoc without a script-restricting sandbox",
		"A non-literal srcDoc value supplies HTML to an iframe. Without a known sandbox that restricts scripts, untrusted HTML may execute script. Review its origin and isolation.",
		"Sanitize untrusted HTML and use a restrictive sandbox; prefer ordinary text rendering where possible.", "https://developer.mozilla.org/en-US/docs/Web/API/HTMLIFrameElement/srcdoc"),
	rule("REACT-CREATE-ELEMENT-HTML", "react", "React createElement supplies dynamic raw HTML",
		"A native element created with dangerouslySetInnerHTML bypasses React's normal text escaping. The value's origin and sanitization need review.",
		"Render text as children or sanitize HTML before supplying it to dangerouslySetInnerHTML.", "https://react.dev/reference/react/createElement"),
	rule("REDUX-SENSITIVE-PERSISTENCE", "redux", "Sensitive-looking Redux state explicitly selected for persistence",
		"A redux-persist whitelist includes state keys named for authentication, tokens, or secrets. The key names do not prove that secrets are present or how storage is protected.",
		"Persist only non-sensitive state. Keep secrets out of persisted slices and review nested persistence and storage protections.", "https://github.com/rt2zz/redux-persist"),
	rule("REDUX-DEVTOOLS-ENABLED", "redux", "Redux DevTools explicitly enabled",
		"configureStore explicitly enables DevTools. This is often intentional during development; review whether production state or action history contains sensitive data.",
		"Use a production-aware DevTools setting and avoid placing secrets in Redux state or actions.", "https://redux.js.org/toolkit/api/configureStore", js, [], undefined, "info"),
	rule("EXPRESS-SESSION-COOKIE-FLAGS", "express", "Express session cookie protections explicitly disabled",
		"express-session options set cookie.secure or cookie.httpOnly to false. Review the deployment's HTTPS and browser access requirements.",
		"Use secure and HttpOnly session cookies in production and configure proxy trust appropriately for TLS termination.", "https://expressjs.com/en/resources/middleware/session/"),
	rule("EXPRESS-TRUST-PROXY", "express", "Express trusts every proxy",
		"Setting trust proxy to true relies on the network and proxy chain to sanitize forwarded headers. Review all paths by which requests can reach the app.",
		"Configure trusted proxy addresses or a topology-appropriate trust function; ensure edge proxies overwrite forwarded headers.", "https://expressjs.com/en/guide/behind-proxies.html"),
	rule("DJANGO-INSECURE-COOKIE", "django", "Django cookie protections explicitly disabled",
		"A Django setting disables Secure session/CSRF cookies or HttpOnly session cookies. Development and proxy deployments need contextual review.",
		"Enable SESSION_COOKIE_SECURE, CSRF_COOKIE_SECURE and SESSION_COOKIE_HTTPONLY in the appropriate production settings.", "https://docs.djangoproject.com/en/5.2/ref/settings/", ["python"],
		[/^\s*(?:SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY)\s*=\s*False\b/], django),
	rule("DJANGO-HSTS-DISABLED", "django", "Django HSTS explicitly disabled",
		"SECURE_HSTS_SECONDS is zero in Django settings. An upstream server may provide HSTS; the scanner does not verify deployed headers.",
		"Review deployed HTTPS and HSTS behavior before selecting an appropriate positive HSTS duration.", "https://docs.djangoproject.com/en/5.2/ref/settings/#secure-hsts-seconds", ["python"],
		[/^\s*SECURE_HSTS_SECONDS\s*=\s*0\b/], django),
	rule("FLASK-INSECURE-COOKIE", "flask", "Flask session cookie protections explicitly disabled",
		"Flask configuration disables Secure or HttpOnly session cookies. Review production HTTPS and access to session cookies from JavaScript.",
		"Enable SESSION_COOKIE_SECURE and SESSION_COOKIE_HTTPONLY in production as appropriate for the deployment.", "https://flask.palletsprojects.com/en/stable/config/", ["python"],
		[/\bconfig\s*\[\s*['"]SESSION_COOKIE_(?:SECURE|HTTPONLY)['"]\s*\]\s*=\s*False\b/,
		 /\bconfig\.update\s*\([^\n]*\bSESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False\b/], flask),
	rule("FLASK-LITERAL-SECRET-KEY", "flask", "Flask secret key stored as a literal",
		"A literal Flask secret key can be exposed through source control and reused across deployments. The scanner does not establish whether it is a production credential.",
		"Load a strong secret through deployment secret management and rotate keys that were exposed.", "https://flask.palletsprojects.com/en/stable/config/#SECRET_KEY", ["python"],
		[/\b\w+\.secret_key\s*=\s*['"][^'"\r\n]{4,}['"]/, /\bconfig\s*\[\s*['"]SECRET_KEY['"]\s*\]\s*=\s*['"][^'"\r\n]{4,}['"]/], flask),
	rule("ASPNET-ANTIFORGERY-DISABLED", "aspnet", "ASP.NET antiforgery validation explicitly bypassed",
		"IgnoreAntiforgeryToken bypasses antiforgery validation. Determine whether this action accepts cookie-authenticated state-changing requests or uses another appropriate defense.",
		"Keep antiforgery protection for cookie-authenticated state changes; document any API authentication design that makes an exception appropriate.", "https://learn.microsoft.com/en-us/aspnet/core/security/anti-request-forgery", ["csharp"],
		[/\[\s*(?:Microsoft\.AspNetCore\.Mvc\.)?IgnoreAntiforgeryToken(?:Attribute)?\b/], aspnet),
	rule("ASPNET-HTTP-METADATA", "aspnet", "ASP.NET authentication metadata HTTPS requirement disabled",
		"RequireHttpsMetadata is false. This allows HTTP metadata endpoints if configured; it does not prove that the current authority uses HTTP.",
		"Require HTTPS metadata in production and verify the configured authority URL.", "https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.authentication.jwtbearer.jwtbeareroptions.requirehttpsmetadata", ["csharp"],
		[/\.RequireHttpsMetadata\s*=\s*false\b/], aspnet),
	rule("ASPNET-CREDENTIALLED-CORS", "aspnet", "Unrestricted credentialed CORS configuration",
		"An unrestricted origin policy is combined with credentials. ASP.NET Core rejects AllowAnyOrigin with AllowCredentials; an always-true origin callback may instead permit credentialed cross-origin access.",
		"Use an explicit trusted-origin allowlist and review whether credentials are required.", "https://learn.microsoft.com/en-us/aspnet/core/security/cors", ["csharp"],
		[/\.AllowAnyOrigin\s*\(\s*\)[^;\n]*\.AllowCredentials\s*\(/,
		 /\.SetIsOriginAllowed\s*\([^;\n]*=>\s*true\s*\)[^;\n]*\.AllowCredentials\s*\(/], aspnet),
];
