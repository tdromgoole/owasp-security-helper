# OWASP Security Helper

![Version](https://badgen.net/vs-marketplace/v/ThomasDromgoole.owasp-security-helper)
![Installs](https://badgen.net/vs-marketplace/i/ThomasDromgoole.owasp-security-helper)
![Downloads](https://badgen.net/vs-marketplace/d/ThomasDromgoole.owasp-security-helper)
![Rating](https://badgen.net/vs-marketplace/rating/ThomasDromgoole.owasp-security-helper)
![License](https://img.shields.io/github/license/tdromgoole/owasp-security-helper)

Find potential security issues in your code and dependencies while you work in VS Code. Review clear explanations, prioritize what matters, and get guidance for fixing findings, with optional GitHub Copilot assistance.

**192 security rules · Code and dependency checks · Shareable reports**

![Security report example](https://raw.githubusercontent.com/tdromgoole/owasp-security-helper/refs/heads/main/images/reportExample.png)

## Get started

1. Install **OWASP Security Helper** from the VS Code Marketplace.
2. Open a supported code file to see findings in the editor and Problems panel.
3. Hover over a finding to understand the concern and review suggested next steps.
4. Run **OWASP Helper: Fast Scan (No large files)** from the Command Palette to review your project.

Choose **Full Scan (Including large files)** for a broader review, or **Check Dependencies** to check the packages your project relies on.

## Find, review, and improve

- **Catch potential risks early.** Check for injection risks, exposed secrets, unsafe input handling, and missing security protections as you code.
- **Get help with fixes.** Review guidance, apply supported quick fixes, or ask GitHub Copilot for help when available.
- **Focus on your project.** Choose which languages and frameworks to check, adjust finding levels, and exclude folders.
- **Track progress.** Save a reviewed scan as a baseline and compare later scans to see new, existing, and resolved findings.
- **Keep review decisions.** Record accepted risks with a reason so future reviews retain context.
- **Share results.** Review findings in a security report and export results for teammates or other tools.

## More reliable CVE downloads in 2.1.1

The optional CVE database helps you look up known vulnerabilities from VS Code. Downloads now retry temporary failures automatically and check the downloaded file before using it. If a download fails, your existing database stays available.

Projects in the same VS Code storage environment share one CVE database, so you only need to download it once. If another window is already updating it, the extension lets you know. Separate environments, such as WSL, containers, or remote connections, may have their own database.

If a workplace sign-in or security page replaces the download, a clearer message helps you identify the problem.

## Works with your stack

Check code across JavaScript, TypeScript, Python, PHP, SQL, HTML, CSS/Sass/Less, shell scripts, PowerShell, Java, C#, C/C++, Rust, Go, Kotlin, Lua, x86 assembly, Swift, Ruby, and Dart. Apache, nginx, and IIS configuration checks are also available.

Dedicated framework checks cover **React, Redux, Express, Django, Flask, ASP.NET Core, Laravel/Blade, Symfony, and WordPress**. Coverage varies by language and framework.

PHP support includes checks for risky uses of user input across multiple lines, plus Laravel/Blade, Symfony, and WordPress guidance. Scans skip Composer's vendor folder by default; existing custom exclusions remain in effect.

Dependency checks support **npm, Composer, pip requirements, Poetry, and Pipenv**, helping you review known security advisories, available updates, and maintenance notices.

## Make reviews part of your workflow

Workspace scans select languages found in your project. Adjust your preferences in **VS Code Settings → OWASP Security Helper**, or run **Set Up a Language** for coding setup guidance.

Use **Show Security Report** to review findings together and jump to affected code. Save and reopen reports, or share them as HTML, Markdown, PDF, or SARIF. PDF export requires Chrome or Microsoft Edge.

After reviewing a complete workspace scan, use **Save Scan Baseline** to track progress. If an upgrade changes the scan scope or makes a baseline incompatible, review a fresh scan before saving a replacement.

## What to expect

Findings highlight potential risks for you to review in the context of your application. Severity helps prioritize impact; confidence describes the supporting evidence. A scan with no findings does not establish that a project is secure, and incomplete checks are identified in reports.

Code scanning runs locally without executing your project. Dependency checks contact external advisory and package services. Copilot assistance requires access to GitHub Copilot and shares finding details and a source excerpt when you choose that action. Reports can contain code and review notes, so check them before sharing.

## More information

- [Language coverage, settings, and scan limits](docs/SCANNING.md)
- [Release notes](CHANGELOG.md)
- [Report a problem or suggest an improvement](https://github.com/tdromgoole/owasp-security-helper/issues)

Released under the [MIT License](LICENSE).
