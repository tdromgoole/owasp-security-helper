# OWASP Security Helper

![Version](https://badgen.net/vs-marketplace/v/ThomasDromgoole.owasp-security-helper)
![Installs](https://badgen.net/vs-marketplace/i/ThomasDromgoole.owasp-security-helper)
![Downloads](https://badgen.net/vs-marketplace/d/ThomasDromgoole.owasp-security-helper)
![Rating](https://badgen.net/vs-marketplace/rating/ThomasDromgoole.owasp-security-helper)
![License](https://img.shields.io/github/license/tdromgoole/owasp-security-helper)

Find potential security issues in your code and dependencies while you work in VS Code. Understand the concern, review the evidence, and take action with fix guidance and optional GitHub Copilot assistance.

**185 security rules · Language and framework controls · Dependency checks · Shareable reports**

![Security report example](https://raw.githubusercontent.com/tdromgoole/owasp-security-helper/refs/heads/main/images/reportExample.png)

## Get started

1. Install **OWASP Security Helper** from the VS Code Marketplace.
2. Open a supported code file to see findings in the editor and Problems panel.
3. Hover over a finding or use its lightbulb menu for guidance and available actions.
4. Open the Command Palette and run **OWASP Helper: Fast Scan (No large files)** for a project-wide review.

Choose **Full Scan (Including large files)** for a broader scan that also checks dependencies, or run **Check Dependencies** separately. Search for **OWASP Helper** in the Command Palette to find all actions.

## What you can do

- **Find risks as you code.** Review potential injection, exposed secrets, unsafe input handling, and missing security protections.
- **Understand each finding.** See the affected code, an explanation, confidence information, and suggested next steps.
- **Review fixes with context.** Apply an available targeted quick fix or choose **Ask Copilot to fix** to open a review in Copilot Chat.
- **Record accepted risks.** Add a suppression with a reason. New suppressions reactivate when the reviewed code changes.
- **Focus on changes.** Compare workspace scans with a saved baseline to see new, existing, and resolved findings.
- **Share your review.** Save reports and export results for teammates or other security tools.

Version **2.0** adds broader language and framework coverage, more responsive background scanning, stronger review safeguards, and more reliable dependency checks.

## Works with your stack

Code checks support JavaScript, TypeScript, JSX/TSX, Python, PHP, SQL, HTML, CSS, Sass/SCSS, Less, Bash/Shell, Windows batch, PowerShell, Java, C#, C/C++, Rust, Go, Kotlin, Lua, x86 assembly, Swift, Ruby, and Dart. Apache, nginx, and IIS configuration checks are also available.

Dedicated framework checks cover **React, Redux, Express, Django, Flask, and ASP.NET Core**.

Coverage varies by language and focuses on selected security patterns. Run **OWASP Helper: Set Up a Language** for coding setup guidance. Install the appropriate language extension, runtime, or compiler for your platform. See the [language setup and scanning guide](docs/SCANNING.md) for details.

## Choose what you check

Workspace scans automatically select languages found in your project. Turn individual languages and dedicated framework checks on or off in **VS Code Settings → OWASP Security Helper**. Explicit language selections are respected.

You can also choose severity and confidence levels, exclude folders, manage ignored rules, and adjust automatic scanning. Background scanning and reuse of unchanged results help keep the editor responsive. Incomplete scans are clearly marked; use **Show Scan Logs** for details.

## Review findings and track progress

Severity helps you prioritize potential impact. Confidence explains the evidence supporting a finding. Findings need review in the context of your application; a scan with no findings does not establish that the project is secure.

After reviewing a complete workspace scan, use **Save Scan Baseline**. Later reports show what is new, still present, or resolved. Skipped files and accepted risks remain separate from resolved findings. Baseline comparison requires a single-folder workspace and compatible scan settings.

Quick fixes are optional and leave saving to you. Editor actions reject outdated findings after code changes. GitHub Copilot access is required for Copilot assistance.

## Check your dependencies

Review known advisory matches, available updates, and maintenance notices for npm, Composer, pip requirements, Poetry, and Pipenv dependencies. Checks use locked or pinned versions; installed runtime environments are not inspected.

Reports distinguish completed checks from failed lookups and unresolved versions. Dependency scans support cancellation, retrieve additional advisory pages within resource limits, and share repeated registry lookups during each scan.

Online checks work independently of the optional local CVE database. Use **Open CVE Database** to download and search that catalogue. Local package-name matches are clearly identified as candidates requiring further review.

## Save and share reports

Open **Show Security Report** to review findings together and jump to affected code. Save and reopen reports, or share them as HTML, Markdown, PDF, or SARIF. PDF export requires Chrome or Microsoft Edge. **Export SARIF** uses the last workspace scan in a single-folder workspace and preserves incomplete-scan status.

Code scanning runs locally without executing project code. Dependency lookups contact external advisory and package services. Choosing a Copilot action opens chat with finding details and a source excerpt. Reports may contain source snippets or review reasons, so review them before sharing. SARIF exports omit source snippets.

## Upgrading to 2.0

Run a fresh workspace scan and review the expanded findings. Automatic workspace language selection and improved JavaScript/TypeScript analysis are enabled by default; existing language overrides remain in effect.

If a saved baseline is incompatible with the new rules or scan scope, review a complete scan and save a replacement baseline. Secret findings now provide guidance in place of the generic automatic replacement; targeted TLS quick fixes are available for supported JavaScript/TypeScript code.

## More information

- [Language setup, settings, scan limits, and developer checks](docs/SCANNING.md)
- [Release notes](CHANGELOG.md)
- [Report a problem or suggest an improvement](https://github.com/tdromgoole/owasp-security-helper/issues)

Released under the [MIT License](LICENSE).
