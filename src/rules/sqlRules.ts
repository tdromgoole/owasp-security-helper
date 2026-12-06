import { SecurityRule } from "../types";

/** Advisory, line-based checks for SQL Server, PostgreSQL and MySQL scripts. */
export const sqlRules: SecurityRule[] = [
	{
		id: "SQL-PUBLIC-GRANT", category: "A01: Broken Access Control",
		title: "Privileges granted to PUBLIC", severity: "warning", languages: ["sql"],
		description: "A grant to PUBLIC can expose database objects to every database user. Review the intended access boundary.",
		patterns: [/\bGRANT\s+[^;]+\bTO\s+(?:PUBLIC|\[PUBLIC\]|"PUBLIC")(?=\s|;|$)/i],
		fixDescription: "Grant only required privileges to a dedicated application role instead of PUBLIC.",
		reference: "https://www.postgresql.org/docs/current/sql-grant.html",
	},
	{
		id: "SQL-GRANT-OPTION", category: "A01: Broken Access Control",
		title: "Delegation of database privileges", severity: "warning", languages: ["sql"],
		description: "WITH GRANT OPTION allows the recipient to pass privileges to other users. Confirm this delegation is required.",
		patterns: [/\bGRANT\s+[^;]+\bWITH\s+GRANT\s+OPTION\b/i],
		fixDescription: "Remove WITH GRANT OPTION unless the recipient must administer these privileges.",
		reference: "https://www.postgresql.org/docs/current/sql-grant.html",
	},
	{
		id: "SQL-XP-CMDSHELL", category: "A05: Security Misconfiguration",
		title: "SQL Server operating system command execution", severity: "critical", languages: ["sql"],
		description: "Executing xp_cmdshell runs operating system commands using the database server's security context.",
		patterns: [/\bEXEC(?:UTE)?\s+(?:(?:\[?\w+\]?\.){0,2})\[?xp_cmdshell\]?\b/i],
		fixDescription: "Move operating system tasks outside the database and keep xp_cmdshell disabled when unused.",
		reference: "https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/xp-cmdshell-server-configuration-option",
	},
	{
		id: "SQL-TRUSTWORTHY", category: "A05: Security Misconfiguration",
		title: "SQL Server database marked TRUSTWORTHY", severity: "warning", languages: ["sql"],
		description: "Enabling TRUSTWORTHY expands the trust boundary for code in the database. Review ownership and privilege escalation risks.",
		patterns: [/\bALTER\s+DATABASE\s+[^;]+\bSET\s+TRUSTWORTHY\s+ON\b/i],
		fixDescription: "Keep TRUSTWORTHY OFF and use narrowly scoped permissions or signed modules where appropriate.",
		reference: "https://learn.microsoft.com/en-us/azure/azure-sql/database/sql-database-vulnerability-assessment-rules",
	},
	{
		id: "SQL-DYNAMIC-CONCAT", category: "A03: Injection",
		title: "Concatenated dynamic SQL", severity: "warning", languages: ["sql"],
		description: "Concatenation at a dynamic SQL execution site may allow SQL injection when a value is untrusted. Review the source of each value.",
		patterns: [/\bEXEC(?:UTE)?\s*\(\s*[^;]*\+\s*@\w+/i, /\bEXECUTE\s+(?:IMMEDIATE\s+)?[^;]*\|\|\s*\w+/i],
		fixDescription: "Bind data as parameters. Allowlist identifiers that cannot be parameterized; avoid concatenating untrusted SQL fragments.",
		reference: "https://owasp.org/www-community/attacks/SQL_Injection",
	},
	{
		id: "SQL-EMBEDDED-PASSWORD", category: "A07: Identification and Authentication Failures",
		title: "Password embedded in SQL account definition", severity: "warning", languages: ["sql"],
		description: "A literal password in an account creation or alteration statement can expose credentials through source control and shared scripts.",
		patterns: [/\b(?:CREATE|ALTER)\s+(?:USER|LOGIN|ROLE)\s+[^;]*\b(?:PASSWORD\s*(?:=\s*)?|IDENTIFIED\s+BY\s*)N?'[^']+'/i],
		fixDescription: "Provision credentials through a secret management workflow and rotate any credentials already committed.",
		reference: "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
	},
	{
		id: "SQL-COPY-PROGRAM", category: "A05: Security Misconfiguration",
		title: "PostgreSQL COPY executes an external program", severity: "warning", languages: ["sql"],
		description: "COPY TO/FROM PROGRAM executes a command on the database server. Review the command, its inputs, and who can run this script.",
		patterns: [/\bCOPY\s+[^;]+\b(?:FROM|TO)\s+PROGRAM\s*'/i],
		fixDescription: "Prefer client-side data transfer and avoid granting server program execution privileges to application roles.",
		reference: "https://www.postgresql.org/docs/current/sql-copy.html",
	},
];
