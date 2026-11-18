# OWASP Security Helper

![Version](https://badgen.net/vs-marketplace/v/ThomasDromgoole.owasp-security-helper)
![Installs](https://badgen.net/vs-marketplace/i/ThomasDromgoole.owasp-security-helper)
![Downloads](https://badgen.net/vs-marketplace/d/ThomasDromgoole.owasp-security-helper)
![Rating](https://badgen.net/vs-marketplace/rating/ThomasDromgoole.owasp-security-helper)
![License](https://img.shields.io/github/license/tdromgoole/owasp-security-helper)

Find common security risks while you work in VS Code. OWASP Security Helper highlights code worth reviewing, explains the concern, and helps you take the next step with fix guidance and GitHub Copilot.

**133 security rules**, project-wide reports, and dependency checks help you make security review part of your everyday workflow.

![Security report example](https://raw.githubusercontent.com/tdromgoole/owasp-security-helper/refs/heads/main/images/reportExample.png)

## Get started

1. Install **OWASP Security Helper** from the VS Code Marketplace.
2. Open a supported code file to see findings in your editor.
3. Hover over a finding or open its lightbulb menu for an explanation and next steps.
4. Open the Command Palette and run **OWASP Helper: Fast Scan (No large files)** for a project-wide review.

For a broader review that includes large files and dependency checks, choose **OWASP Helper: Full Scan (Including large files)**.

## Review security as you code

- **Find risks early.** See potential issues highlighted as you edit and save.
- **Understand the concern.** Each finding explains the risk and offers guidance or a reference.
- **Get help with a fix.** Choose **Ask Copilot to fix** from a finding's lightbulb menu to open chat with the relevant details. GitHub Copilot access is required for this feature.
- **Keep accepted risks documented.** Add a justification through the lightbulb menu when you have reviewed a finding and decided to accept it.

The checks cover common risks such as injection, exposed secrets, unsafe input handling, and missing web security protections. They draw on OWASP Top 10 and CISA Secure-by-Design guidance.

## See the bigger picture

Open **OWASP Helper: Show Security Report** to review findings together, filter by severity, and jump to the affected code. Export reports to Markdown or PDF to share with your team. PDF export requires Chrome or Microsoft Edge.

Run **OWASP Helper: Check Dependencies** to look for known vulnerabilities, available updates, and signs that a package is no longer maintained. Checks support npm, Composer, and Python dependency files, including nested npm packages recorded in a lockfile.

You can also download a local CVE catalogue through **OWASP Helper: Open CVE Database** for offline research. The report shows its freshness and separates possible local matches from verified dependency findings.

## Understand your results

Findings are prompts for review. Consider how the code is used and review suggested changes before applying them.

- **Incomplete checks are visible.** If a vulnerability service is unavailable or a package's exact version cannot be determined, the report tells you which checks need follow-up.
- **Local CVE matches need review.** A matching package name alone does not establish that your installed version is affected. These appear in a separate, unverified section.
- **PHP findings stay visible until reviewed.** Nearby validation code does not automatically dismiss a finding. You can record a justification after checking it yourself.

Use the results alongside code review and other security checks. A report with no findings does not guarantee that a project is secure.

## Supported files

JavaScript, TypeScript, JSX, TSX, PHP, and Python, plus supported Apache, IIS, and nginx configuration files.

Dependency checks support npm, Composer, pip requirements, Poetry, and Pipenv. Exact locked or pinned versions provide the clearest results. Online vulnerability and update lookups require internet access.

## Make it fit your project

Search for **OWASP Security Helper** in VS Code Settings to choose which severities to show, exclude folders, manage ignored rules, and adjust automatic checks.

For scan, report, dependency, and database actions, open the Command Palette and search for **OWASP Helper**.

## Release notes and support

See the [changelog](CHANGELOG.md) for what changed in each release. Report problems or suggest improvements on [GitHub](https://github.com/tdromgoole/owasp-security-helper/issues).

Released under the [MIT License](LICENSE).
