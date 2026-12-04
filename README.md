# OWASP Security Helper

![Version](https://badgen.net/vs-marketplace/v/ThomasDromgoole.owasp-security-helper)
![Installs](https://badgen.net/vs-marketplace/i/ThomasDromgoole.owasp-security-helper)
![Downloads](https://badgen.net/vs-marketplace/d/ThomasDromgoole.owasp-security-helper)
![Rating](https://badgen.net/vs-marketplace/rating/ThomasDromgoole.owasp-security-helper)
![License](https://img.shields.io/github/license/tdromgoole/owasp-security-helper)

Find common security risks while you work in VS Code. OWASP Security Helper highlights code worth reviewing, explains the concern, and helps you take the next step with fix guidance and GitHub Copilot.

**133 security rules**, project-wide reports, dependency checks, and scan comparisons help you focus your security review.

![Security report example](https://raw.githubusercontent.com/tdromgoole/owasp-security-helper/refs/heads/main/images/reportExample.png)

## Get started

1. Install **OWASP Security Helper** from the VS Code Marketplace.
2. Open a supported code file to see findings in your editor.
3. Hover over a finding or open its lightbulb menu for an explanation and next steps.
4. Run **OWASP Helper: Fast Scan (No large files)** from the Command Palette for a project-wide review.

Choose **OWASP Helper: Full Scan (Including large files)** for a broader review that also checks dependencies.

## Understand findings and take action

See potential risks as you edit and save, including injection, exposed secrets, unsafe input handling, and missing web security protections. Checks draw on OWASP Top 10 and CISA Secure-by-Design guidance.

Each finding explains the concern and points to the affected code. Reports include the source evidence, fix guidance, and example alternatives for selected findings. Choose **Ask Copilot to fix** from the lightbulb menu to open chat with the relevant details. GitHub Copilot access is required for this feature.

When you have reviewed a finding and accepted the risk, choose **Suppress** or **Add Justification** to record your reason. New suppressions reactivate when the reviewed code changes, helping accepted risks stay relevant.

## Focus on what changed

Review a workspace scan, then run **OWASP Helper: Save Scan Baseline** to accept it as your comparison point. Future reports separate **new**, **existing**, and **resolved** static findings so you can focus on changes.

Moving a line does not make an unchanged finding new. Incomplete scans and suppressed findings are kept separate from resolved findings. Your baseline stays in place until you explicitly replace it.

Comparison requires a single-folder workspace, matching scan settings, and a completed baseline scan with no skipped files. Dependency findings are reviewed separately.

## Know what was checked

Run **OWASP Helper: Check Dependencies** to review known vulnerabilities, available updates, and signs that a package is no longer maintained.

The dependency reports show:

- The exact locked or pinned version checked and where it came from.
- Advisory sources and when checks ran.
- Completed checks, failed lookups, and packages whose versions could not be resolved.
- Dependency paths where supported npm lockfiles provide them.
- The age of your local CVE database, with local name matches clearly marked as unverified.

Online vulnerability checks use OSV and work independently of the optional local CVE database. Open **OWASP Helper: Open CVE Database** to download and search the local catalogue. Downloads run in the background, support cancellation, and preserve the existing database if a refresh fails. If a baseline download fails, choose **Show Logs** for details.

## Review and share reports

Open **OWASP Helper: Show Security Report** to review findings together, filter by severity, and jump to the affected code. Save and reopen reports, or export them to Markdown or PDF to share with your team. PDF export requires Chrome or Microsoft Edge.

Findings are prompts for review. Consider how the code is used before applying a suggested change. A completed check with no known vulnerabilities is different from a failed or skipped check, and a resolved finding means the pattern is no longer detected. Use the results alongside code review and other security checks.

## Supported projects

Code checks support JavaScript, TypeScript, JSX, TSX, PHP, and Python, plus supported Apache, IIS, and nginx configuration files.

Dependency checks support npm, Composer, pip requirements, Poetry, and Pipenv. Locked or pinned versions provide the clearest results; runtime installations are not inspected. Online vulnerability and update lookups require internet access.

## Make it fit your project

Search for **OWASP Security Helper** in VS Code Settings to choose severities, exclude folders, manage ignored rules, and adjust automatic checks.

For scan, report, comparison, dependency, and database actions, open the Command Palette and search for **OWASP Helper**.

## Release notes and support

See the [changelog](CHANGELOG.md) for release details. Report problems or suggest improvements on [GitHub](https://github.com/tdromgoole/owasp-security-helper/issues).

Released under the [MIT License](LICENSE).
