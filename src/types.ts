// Types shared across the extension

export type Severity = "critical" | "warning" | "info";
export type FrameworkId = "react" | "redux" | "express" | "django" | "flask" | "aspnet" | "laravel" | "symfony" | "wordpress";
export type Confidence = "low" | "medium";
export interface EvidenceReference {
	text: string;
	line: number;
	startChar: number;
	endLine: number;
	endChar: number;
}
export interface FindingEvidence {
	method: "pattern" | "syntax" | "input-reference" | "missing-configuration";
	confidence: Confidence;
	summary: string;
	references?: EvidenceReference[];
}

export interface SecurityRule {
	framework?: FrameworkId;
	/** Optional source-context gate for framework-specific pattern rules. */
	requiresDocumentMatch?: RegExp;
	/** Unique rule identifier, e.g. "A03-SQL-INJECTION" */
	id: string;
	/** OWASP / CSP / general category */
	category: string;
	/** Short human-readable title */
	title: string;
	/** Detailed description of the vulnerability */
	description: string;
	/** Severity level */
	severity: Severity;
	/** Languages this rule applies to. Empty = all supported languages. */
	languages: string[];
	/**
	 * Regex patterns to match against each document line.
	 * A match triggers the diagnostic.
	 */
	patterns: RegExp[];
	/**
	 * When set, the rule fires if this pattern does NOT match anywhere in the
	 * full document text. Use for "missing required header/directive" checks.
	 * The rule still respects the `languages` filter.
	 */
	documentMustMatch?: RegExp;
	/**
	 * When set, the rule only applies to files whose base name matches this
	 * pattern. Useful for restricting broad language IDs (e.g. "xml") to
	 * specific config files such as web.config.
	 */
	fileNamePattern?: RegExp;
	/** Suggested fix description shown in the Quick Fix menu */
	fixDescription?: string;
	/** Reference URL for more information */
	reference?: string;
}

export interface SecurityFinding {
	/** Editor action guard; absent on workspace/report findings. */
	documentVersion?: number;
	documentLanguage?: string;
	/** Ephemeral, syntax-derived edit; never restored from saved reports. */
	suggestedFix?: { title: string; line: number; startChar: number; endChar: number; originalText: string; replacement: string };
	evidence?: FindingEvidence;
	rule: SecurityRule;
	/** 0-based line index */
	line: number;
	/** 0-based start char */
	startChar: number;
	/** 0-based end char */
	endChar: number;
	/** End line for a syntax-aware, potentially multiline finding. Defaults to line. */
	endLine?: number;
	/** The matched source text */
	matchedText: string;
	filePath: string;
	/**
	 * When set, the finding was suppressed by an `owasp-ignore` comment.
	 * Contains the justification text from that comment.
	 */
	justification?: string;
	/** Source reviewed at scan time; used to reject stale suppressions. */
	reviewedSource?: string;
	documentLevel?: boolean;
}
