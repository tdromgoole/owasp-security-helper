import * as vscode from "vscode";
import { diagnosticFinding } from "./diagnosticSnapshots";
import { ALL_RULES } from "./rules";
import { SecurityRule } from "./types";
const RULE_MAP = new Map<string, SecurityRule>(ALL_RULES.map((r) => [r.id, r]));

export class SecurityCodeActionProvider implements vscode.CodeActionProvider {
	public static readonly providedCodeActionKinds = [
		vscode.CodeActionKind.QuickFix,
	];

	provideCodeActions(
		document: vscode.TextDocument,
		range: vscode.Range,
		context: vscode.CodeActionContext,
	): vscode.CodeAction[] {
		const actions: vscode.CodeAction[] = [];

		for (const diag of context.diagnostics) {
			if (diag.source !== "OWASP Security Helper") {
				continue;
			}

			const ruleId =
				typeof diag.code === "object" && diag.code !== null
					? String(diag.code.value)
					: String(diag.code);

			const rule = RULE_MAP.get(ruleId);
			if (!rule) {
				continue;
			}
			const finding = diagnosticFinding(document, diag);
			if (!finding) { continue; }

			// Only worker-produced, syntax-derived edits are eligible for a direct fix.
			if (finding.suggestedFix) {
				const fix = new vscode.CodeAction(`Fix: ${finding.suggestedFix.title}`, vscode.CodeActionKind.QuickFix);
				fix.command = { command: "owaspHelper.applySecurityFix", title: finding.suggestedFix.title, arguments: [document, diag] };
				fix.diagnostics = [diag];
				fix.isPreferred = false;
				actions.push(fix);
			}

			// ── Quick Fix: show fix guidance if fixDescription is available ─────────
			if (rule.fixDescription) {
				const guidanceLabel =
					rule.fixDescription.length > 60
						? `💡 How to fix: ${rule.fixDescription.slice(0, 57)}…`
						: `💡 How to fix: ${rule.fixDescription}`;
				const guidance = new vscode.CodeAction(
					guidanceLabel,
					vscode.CodeActionKind.QuickFix,
				);
				guidance.command = {
					command: "owaspHelper.showFixGuidance",
					title: "Show Fix Guidance",
					arguments: [rule.fixDescription, rule.reference],
				};
				guidance.diagnostics = [diag];
				actions.push(guidance);
			}

			// ── Quick Fix: suppress this rule for the line (comment) ─────────────
			const suppress = new vscode.CodeAction(
				`Suppress: Add owasp-ignore comment for ${ruleId}`,
				vscode.CodeActionKind.QuickFix,
			);
			suppress.command = {
				command: "owaspHelper.suppressFinding", title: "Suppress Finding",
				arguments: [finding],
			};
			suppress.diagnostics = [diag];
			actions.push(suppress);

			// ── Quick Fix: open reference docs ───────────────────────────────────
			if (rule.reference) {
				const openDocs = new vscode.CodeAction(
					`Open OWASP reference: ${ruleId}`,
					vscode.CodeActionKind.QuickFix,
				);
				openDocs.command = {
					command: "vscode.open",
					title: "Open Reference",
					arguments: [vscode.Uri.parse(rule.reference)],
				};
				openDocs.diagnostics = [diag];
				actions.push(openDocs);
			}

			// ── Ask Copilot to fix this finding ──────────────────────────────────
			const askCopilot = new vscode.CodeAction(
				`Ask Copilot to fix: ${ruleId}`,
				vscode.CodeActionKind.QuickFix,
			);
			askCopilot.command = {
				command: "owaspHelper.askCopilotToFix",
				title: "Ask Copilot to Fix",
				arguments: [rule, diag, document, document.version],
			};
			askCopilot.diagnostics = [diag];
			actions.push(askCopilot);
		}

		return actions;
	}
}
