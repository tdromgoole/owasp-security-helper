# Scanning and language setup

This guide covers language setup, scan behavior, configuration, and practical limits for OWASP Security Helper 2.1. For an overview and first steps, see the [README](../README.md).

## Language coverage and coding setup

Code checks support JavaScript, SQL, HTML/CSS/Sass, Python, Bash/Shell, TypeScript, Java, C#, PowerShell, C++, C, Rust, PHP, Go, Kotlin, Lua, x86 assembly, Swift, Ruby, and Dart. Apache, IIS, and nginx configuration checks are also available. Shell coverage includes Bash/POSIX/Zsh/Ksh, Fish, and Windows batch; it does not cover every shell dialect. Assembly checks target x86/x86_64 calls to selected C library functions, not all architectures.

New language coverage starts with focused checks for risky process execution, deserialization, TLS bypasses, unsafe memory conversions, unbounded string functions, and web resource settings. Most rules are line-based review checks. Fourteen JavaScript/TypeScript rules now use syntax analysis as described below. Checks do not perform full data-flow analysis or compiler type checking. Multiline calls outside the syntax-aware checks, aliases, and indirect data flows can be missed; patterns in comments or strings in other languages may also need review. HTML checks do not recursively analyze embedded JavaScript, and the initial CSS checks are limited to HTTP imports and legacy expressions.

### Write and run these languages in VS Code

Run **OWASP Helper: Set Up a Language** to choose a language and open its setup guide. VS Code supplies editing features directly or through language extensions; install the appropriate runtime, compiler, SDK, and debugger for your platform. OWASP Helper adds security diagnostics and does not install or replace those tools. The [VS Code language overview](https://code.visualstudio.com/docs/languages/overview) explains this separation.

| Language | Scanned source files | VS Code coding setup / runtime |
| --- | --- | --- |
| JavaScript / JSX | `.js`, `.jsx`, `.mjs`, `.cjs` | [Built-in editing](https://code.visualstudio.com/docs/languages/javascript); Node.js or a browser |
| TypeScript / TSX | `.ts`, `.tsx`, `.mts`, `.cts` | [Built-in editing](https://code.visualstudio.com/docs/languages/typescript); TypeScript compiler and Node.js/browser |
| SQL | `.sql` | [SQL Server example](https://code.visualstudio.com/docs/languages/tsql); database tools and extension matching your database |
| HTML | `.html`, `.htm`, `.xhtml` | [Built-in HTML support](https://code.visualstudio.com/docs/languages/html) and a browser |
| CSS / SCSS / Less | `.css`, `.scss`, `.less` | [Built-in style editing](https://code.visualstudio.com/docs/languages/css); browser and SCSS/Less build tools as needed |
| Sass (indented) | `.sass` | [Sass language extension](https://marketplace.visualstudio.com/items?itemName=Syler.sass-indented) for editing; a [Sass compiler](https://sass-lang.com/install/) to generate CSS |
| Python | `.py` | [Microsoft Python extension](https://code.visualstudio.com/docs/languages/python) and Python interpreter |
| Bash / Shell / Batch | `.sh`, `.bash`, `.zsh`, `.ksh`, `.fish`, `.bat`, `.cmd` | [Matching terminal profile](https://code.visualstudio.com/docs/terminal/profiles); install the shell or use WSL on Windows; batch uses cmd.exe |
| Java | `.java` | [Extension Pack for Java](https://code.visualstudio.com/docs/languages/java) and JDK |
| C# | `.cs`, `.csx` | [Microsoft C# tooling](https://code.visualstudio.com/docs/languages/csharp) and .NET SDK |
| PowerShell | `.ps1`, `.psm1`, `.psd1` | [Microsoft PowerShell extension](https://code.visualstudio.com/docs/languages/powershell) and PowerShell |
| C++ | `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`, `.hxx`, `.C` | [C/C++ extension](https://code.visualstudio.com/docs/languages/cpp) and compatible compiler/debugger |
| C | `.c`, `.h` | [C/C++ extension](https://code.visualstudio.com/docs/languages/cpp) and C compiler/debugger; `.h` defaults to C for workspace discovery |
| Rust | `.rs` | [rust-analyzer](https://code.visualstudio.com/docs/languages/rust) and Rust/Cargo toolchain |
| PHP | `.php`, `.phtml`, `.inc`, `.blade.php` | [PHP editing](https://code.visualstudio.com/docs/languages/php), PHP runtime, and optional completion/debug extensions |
| Go | `.go` | [Go extension](https://code.visualstudio.com/docs/languages/go) and Go toolchain |
| Kotlin | `.kt`, `.kts` | [Kotlin extension](https://marketplace.visualstudio.com/items?itemName=fwcd.kotlin), JDK, and Gradle/Maven project |
| Lua | `.lua` | [Lua language server](https://marketplace.visualstudio.com/items?itemName=sumneko.lua) and Lua interpreter; separate debugger if needed |
| x86 Assembly | `.asm`, `.nasm`, `.s`, `.S` | [x86/x86_64 language extension](https://marketplace.visualstudio.com/items?itemName=13xforever.language-x86-64-assembly), NASM/YASM, linker and platform debugger |
| Swift | `.swift` | [Swift extension](https://marketplace.visualstudio.com/items?itemName=swiftlang.swift-vscode) and Swift toolchain; Apple SDKs are needed for Apple-platform targets |
| Ruby | `.rb`, `.rake`, `.gemspec`, `Gemfile`, `Rakefile` | [Ruby language/debug extensions](https://code.visualstudio.com/docs/languages/ruby) and Ruby runtime |
| Dart | `.dart` | [Dart extension](https://marketplace.visualstudio.com/items?itemName=Dart-Code.dart-code) and Dart SDK, or Flutter SDK for Flutter projects |

Indented `.sass` files share the CSS/Sass switch and the basic HTTP-import and legacy-expression checks. Suppressions use `//` comments at the same indentation as the reviewed line. Sass is not compiled by the scanner; imports, variables, interpolation, and mixins are not evaluated.

For editor scans, select the matching language mode and install its language extension when VS Code does not recognize it. Assembly language IDs supported by the scanner are `asm`, `nasm`, and `asm-intel-x86-generic`. Language toolchains and target-platform SDKs are separate from scanner support; for example, Swift editing does not make Apple SDKs available on Windows.

Dependency checks support npm, Composer, pip requirements, Poetry, and Pipenv. Locked or pinned versions provide the clearest results; runtime installations are not inspected. Online vulnerability and update lookups require internet access.

## Settings and scanning behavior

Search for **OWASP Security Helper** in VS Code Settings to choose severities, exclude folders, manage ignored rules, and adjust automatic checks.

Each language has its own switch under **OWASP Security Helper → Languages**, including all the languages above plus Apache, nginx, and IIS/XML. JSX follows JavaScript, TSX follows TypeScript, Sass (`.sass` and SCSS) and Less follow CSS, and shell/batch dialects share the Shell switch. Languages are available by default, with workspace scope selected automatically from detected files. An explicit **false** disables a language, and an explicit **true** keeps it selected even when detection finds no evidence. Only applicable rules run for each file. JavaScript and TypeScript share npm dependency checks, which run if either language is enabled. Python and PHP switches also control their dependency checks. Changes clear stale findings and require a fresh workspace scan for a report or baseline comparison.

### Automatic language selection

`owaspHelper.autoDetectLanguages` defaults to `true`. The first workspace scan detects languages from supported source filenames and selected project manifests without reading or executing their contents. Manifests such as `package.json`, `tsconfig.json`, `pyproject.toml`, and `Cargo.toml` can indicate a language even before source files exist. Later scans reuse the detected selection to narrow file discovery. File creation/deletion, folder changes, and scan-setting changes invalidate the selection. `.securityReport` and `.git` are always excluded so generated reports cannot make the scanner discover or scan itself.

Detection does not rewrite settings. Explicit language switches override it; set `owaspHelper.autoDetectLanguages` to `false` to use only the switches. Editor scanning uses the opened document's language directly, including new or unsaved documents, without searching the workspace on every edit. Dependency scanning already discovers supported manifests and honors its associated language switches. Language scope and JavaScript analysis mode are included in baseline compatibility checks.

### Syntax-aware JavaScript and TypeScript

`owaspHelper.javascriptAnalysis` defaults to `syntax`. Eight general checks use parsed syntax for eval/Function, DOM HTML sinks, dynamic SQL execution sites, process execution, React `dangerouslySetInnerHTML`, string timers, sensitive browser storage, and child-process input. They can span lines and distinguish executable calls from comments, string examples, regular expressions, and JSX text. Direct ES imports and common CommonJS bindings for `child_process` are recognized without loading those packages. Remaining pattern rules ignore matches starting inside inert literal text; credential, sensitive-comment, URL, and CSP rules intentionally continue inspecting content.

Multiline findings highlight their full source range. Suppression fingerprints cover all reviewed lines, so changing an argument on another line reactivates the finding. Nested JSX uses JSX comment syntax for suppressions, and the reviewed range is preserved in saved reports.

The parser is packaged separately and loaded only when needed for JavaScript/TypeScript. Parsed results are cached for unchanged source with limits on retained source and document count. Files over 1 MiB, or parser failures, use the existing bounded line checks. Set `owaspHelper.javascriptAnalysis` to `patterns` for legacy behavior. This is syntax analysis with input-name heuristics, not type checking or complete taint analysis: project imports are not resolved, indirect aliases and assignments are not tracked, and source code is never executed.

### Framework checks

Dedicated checks cover React raw HTML and iframe `srcDoc`; Redux persistence of sensitive state and explicitly enabled DevTools; Express session cookie flags and unrestricted proxy trust; Django cookie/HSTS settings; Flask cookie flags and literal secret keys; and ASP.NET Core antiforgery bypasses, HTTP metadata, and credentialled CORS settings. These are review findings: deployment context and actual exploitability still require investigation. ASP.NET Core rejects `AllowAnyOrigin().AllowCredentials()`; the check also identifies unrestricted origin predicates combined with credentials.

Use `owaspHelper.frameworks.react`, `.redux`, `.express`, `.django`, `.flask`, or `.aspnet` to disable dedicated checks independently. All default to `true`; language switches still apply. Shared language security checks remain active. Framework selections are included in worker cache identity and baseline compatibility.

Six additional JavaScript/TypeScript syntax checks recognize direct top-level ES imports or CommonJS bindings, JSX, and a single top-level constant options object. Linked configuration and call sites share a reviewed range, so changing configuration expires its suppression. Shadowed bindings and unknown overriding spreads are handled conservatively. Indirect aliases, later mutations, inherited options, and external configuration are not evaluated. These six checks do not run in `patterns` mode or for files above the 1 MiB syntax limit. No framework package is installed, loaded, or executed.

Django, Flask, and ASP.NET checks use line patterns gated by local imports or recognizable configuration markers and retain low-confidence evidence. Comments can supply those context markers; aliases, multiline statements, and settings in other files may be missed. Redux DevTools is informational because explicit enablement alone does not establish exposure in production.

### Background and incremental scanning

Editor and workspace code scans share one background worker, started only when analysis is needed. Parsing and rule matching run outside the editor thread. Editor requests take priority over queued workspace files. Edits cancel superseded editor work, and late responses are discarded if the document, language mode, or settings changed. Source snapshots are analyzed as data; project files, imports, and scripts are never executed by the worker.

Completed results are reused when the source text, file path, language, analysis settings, and bundled rule version match. Files are still read to validate their contents; modification timestamps alone do not decide whether a cached result is valid. The in-memory result cache is limited to 128 entries and 8 MiB of serialized findings. It is cleared on relevant configuration changes and extension shutdown. The cache itself is memory-only; security reports and accepted baselines retain their existing file-saving behavior. Workspace progress shows how many completed file results were reused.

`owaspHelper.scanTimeoutMs` defaults to **5000 ms per file** and can be set from 100 to 60000 ms. The limit includes worker startup and analysis but excludes waiting in the queue. Cancellation and timeouts terminate active work; subsequent uncached requests start a new worker. The worker uses a 128 MiB V8 old-generation heap limit, and files producing more than 8 MiB of serialized findings are reported as incomplete rather than silently truncated. These are resource budgets, not guarantees that every file completes within them.

Failed editor scans show a **SCAN-INCOMPLETE** warning. Workspace failures increase the skipped-file count, block saving a complete baseline, and cannot turn unevaluated baseline findings into resolved findings. Run **OWASP Helper: Show Scan Logs** for failure details. The scan summary distinguishes incomplete scans from completed checks with no findings.

SQL checks cover selected SQL Server, PostgreSQL, and MySQL patterns: PUBLIC grants, grant delegation, embedded account passwords, concatenated dynamic SQL, xp_cmdshell calls, TRUSTWORTHY enablement, and COPY PROGRAM. SQL `--` suppression comments are supported. These are line-based review checks, not a SQL parser or a live database audit; statements split across lines and indirect data flows may be missed.

For scan, report, comparison, dependency, and database actions, open the Command Palette and search for **OWASP Helper**.

## Confidence and evidence

Severity describes potential impact if a finding is exploitable. Confidence describes the support for the observation; it is not a probability or proof of a vulnerability. **Low** confidence means a line pattern matched or required configuration was absent from the file. **Medium** confidence means a risky operation was identified in parsed JavaScript/TypeScript syntax. No checks currently claim high confidence or a confirmed exploit.

Syntax findings distinguish risky API usage with unknown input origin from a request-style expression in the checked value. For example, `eval(data)` identifies an execution site; `eval(req.body.code)` also records the visible input expression and its location. These names are heuristic: assignments are not traced, sanitizers are not automatically trusted, and neither example proves an exploitable data-flow path. The Problems panel links recorded input references to source locations. HTML reports, Markdown exports, and reopened reports preserve the evidence and confidence. Older reports without evidence use a conservative low-confidence fallback; reopening a report does not revalidate its recorded evidence.

**Ask Copilot to fix** requests include the scanner observation and up to 8000 characters from the flagged line range. The request asks Copilot to review applicability and input-handling assumptions before suggesting a minimal change, rather than assuming a vulnerability has been confirmed.

`owaspHelper.minimumConfidence` defaults to `all`, so existing findings remain visible. Choosing `medium` shows only syntax-supported findings and hides most pattern-based checks, including most checks outside JavaScript/TypeScript. Use this filter deliberately. It is independent of the severity threshold, does not hide incomplete-scan warnings, and participates in baseline compatibility so hiding findings cannot make them appear resolved.

## Dependency checks and resource limits

Run **OWASP Helper: Check Dependencies** to review known vulnerabilities, available updates, and signs that a package is no longer maintained.

The dependency reports show:

- The exact locked or pinned version checked and where it came from.
- Advisory sources and when checks ran.
- Completed checks, failed lookups, and packages whose versions could not be resolved.
- Dependency paths where supported npm lockfiles provide them.
- The age of your local CVE database, with local name matches clearly marked as unverified.

Online vulnerability checks use OSV and work independently of the optional local CVE database. Open **OWASP Helper: Open CVE Database** to download and search the local catalogue. Downloads run in the background, support cancellation, and preserve the existing database if a refresh fails. If a baseline download fails, choose **Show Logs** for details.

Dependency network requests have a 15-second deadline and an 8 MiB response limit. Cancel stops active requests and prevents further batches and queued package lookups; cancelled dependency runs do not publish a new report. Requests reject incomplete streams, non-success HTTP responses, and invalid JSON instead of treating them as clean results. Registry/update and maintenance coverage is recorded separately from OSV vulnerability checks, with failures shown in both report views. A successful OSV check can therefore appear alongside incomplete maintenance information. Only supported registry and lifecycle checks are evaluated; they do not certify that a package is maintained or safe.

Registry update and maintenance lookups share in-flight work and normalized results within a dependency scan. For example, 20 installations of the same npm package/version need one latest-version request and one deprecation request while those results remain cached, and retain 20 report entries. Version-specific checks keep different versions separate. The cache retains up to 128 completed results and 1 MiB of UTF-8 keys and serialized values/errors, with at most 24 distinct lookups pending. These are cache budgets, not a total heap limit. Evicted or oversized entries can be fetched again. Shared failures remain incomplete for each affected entry, and cancellation stops the shared requests. Each scan starts with a fresh cache and releases it after its metadata phase; OSV checks run for every scan.

OSV continuation requests include only packages that still have another page. Advisory IDs are deduplicated per package entry, and empty pages with continuation tokens remain pending. Completed package checks stay complete if another package's later page fails. [OSV batch API](https://github.com/google/osv.dev/blob/master/docs/api/post-v1-querybatch.md).

Pagination allows up to 10 pages and 5,000 distinct advisories per package entry, with a 30-second deadline for each initial batch of up to 500 package queries and its continuation requests. The full dependency run retains at most 50,000 advisory entries and 16 MiB of normalized advisory JSON; this is a result budget, not a total heap limit. Repeated tokens, tokens longer than 1,024 characters, malformed responses, cancellation, and reached budgets stop affected checks with an explicit incomplete status. Advisories already retrieved remain visible. These limits apply alongside the per-request network limits above.

## Reports and SARIF export

Open **OWASP Helper: Show Security Report** to review findings together, filter by severity, and jump to the affected code. Save and reopen reports, or export them to Markdown or PDF to share with your team. PDF export requires Chrome or Microsoft Edge.

After a workspace scan in a single-folder workspace, run **OWASP Helper: Export SARIF** to save the recorded code findings in SARIF 2.1.0 format. The export includes rule guidance, UTF-16 source locations, confidence and input-reference locations, accepted source suppressions, and content fingerprints. Paths are relative to the workspace and URI-encoded. Source snippets, full source snapshots, and absolute machine paths are omitted; suppression justifications are included. Review these before sharing. Nothing is uploaded automatically, and dependency results are separate.

Cancelled scans or scans with skipped files are exported with `executionSuccessful: false` and an incomplete-coverage notification, including when no findings were produced. A successful export represents the selected scan scope, including language/framework switches and exclusions; it does not certify the entire project is secure. The export uses the last workspace scan snapshot rather than combining live editor results. Scan-setting and workspace-scope changes require a fresh scan. [SARIF specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html).

Findings are prompts for review. Consider how the code is used before applying a suggested change. A completed check with no known vulnerabilities is different from a failed or skipped check, and a resolved finding means the pattern is no longer detected. Use the results alongside code review and other security checks.

## Editor quick fixes

For JavaScript/TypeScript (including JSX/TSX), the TLS finding can offer **Enable TLS certificate verification (review CA configuration)** for an explicit object property `rejectUnauthorized: false`. This optional quick fix changes only the parsed boolean to `true`, leaves the file unsaved, and can be undone. Review the connection's certificate and CA configuration: enabling verification can reject connections that previously bypassed it. See [Node.js TLS options](https://nodejs.org/api/tls.html#tlsconnectoptions-callback).

Direct fixes require syntax mode and a syntactically valid file within the 1 MiB parser limit. Unknown later spreads, computed overrides, unsupported forms, and other languages receive guidance. Lightbulb actions use the recorded scan snapshot; editing the document, changing its language, or closing it invalidates those actions until a fresh scan. Secret findings provide guidance without inserting a generic environment-variable expression into an unknown language or runtime. Saved reports and SARIF contain no executable fix metadata.

## Development and validation

Run `npm run test:scanners` for scanner checks covering every supported language, vulnerable and safer examples, language switches, severity filters, ignored rules, suppressions, diagnostic locations, SQL comments, and missing security headers. These tests run the production scanner and bundled rules with a simulated VS Code host; example code is never executed.

Run `npm test` for the full automated suite, or `npm run test:integration` to test the packaged extension in an isolated local VS Code profile.

Run `npm run test:dependencies` for request limits, pagination, cancellation, metadata sharing, and dependency report regressions.

## PHP analysis and templates

PHP files (`.php`, `.phtml`, `.inc`, and `.blade.php`) now use a bundled PHP parser for selected checks. The `blade` editor language ID is accepted alongside `php`; PHP file paths are also recognized when an editor labels an include file as plain text. No PHP runtime is required for scanning. Composer dependency scanning remains available.

Parsed checks handle multiline output and query calls, and track request input through local variable assignments and concatenation. They recognize superglobals, Laravel request helpers, Symfony request getters, HTML escaping helpers, numeric casts and integer/float validation filters. Query execution checks cover PDO, MySQLi, PostgreSQL, Laravel raw queries, and Doctrine execution methods. Prepared statements with constant queries and bound values avoid the injection finding; HTML escaping does not make a query safe. Request values reaching process execution, file reads, or deserialization also receive review findings.

Laravel checks identify raw Blade output (`{!! !!}`) and explicit CSRF middleware removal. Escaped `{{ }}` output and Blade comments are accepted; block `@php` sections are parsed. Symfony checks identify explicit `csrf_protection => false`. WordPress checks recognize escaping helpers, interpolated `$wpdb->prepare()` queries, and nonce verification calls without a token. Dedicated checks have independent `owaspHelper.frameworks.laravel`, `.symfony`, and `.wordpress` switches; shared PHP checks stay active.

Other PHP rules still use bounded patterns, with comments and inline HTML removed and matches starting inside literal strings skipped after a successful parse. Literal credential and policy checks intentionally keep their existing content inspection. Syntax analysis is limited to 1 MiB; invalid or unsupported PHP falls back to existing line checks. Blade raw-output recognition is a template pattern with its expression checked separately, not a complete Blade compiler. Twig templates and single-expression `@php(...)` directives are not analyzed as PHP.

Input tracking is local and conservative: conditional paths are merged, unknown calls are not trusted as sanitizers, and function scopes are separated. It does not resolve types, imports, cross-file flows, middleware policies, arbitrary validators, closure captures, or every control-flow path. Findings remain review prompts, not proven vulnerabilities. HTML escaping recognition does not establish safety in JavaScript, CSS, URL, or unquoted attribute contexts.

Both Fast Scan and Full Scan now exclude `**/vendor/**` by default. Existing customized exclusion lists keep their values; add this pattern to those lists if desired.

## PHP analysis and templates

PHP files (`.php`, `.phtml`, `.inc`, and `.blade.php`) use a bundled PHP parser for selected checks. The `blade` editor language ID is accepted alongside `php`; PHP file paths are also recognized when an editor labels an include file as plain text. No PHP runtime is required for scanning. Composer dependency scanning remains available.

Parsed checks handle multiline output and query calls, tracking request input through local variable assignments and concatenation. They recognize superglobals, Laravel request helpers, Symfony request getters, HTML escaping helpers, numeric casts and integer/float validation filters. Query execution checks cover PDO, MySQLi, PostgreSQL, Laravel raw queries, and Doctrine execution methods. Constant queries with bound values avoid the injection finding; HTML escaping does not make a query safe. Request values reaching process execution, file reads, or deserialization also receive review findings.

Laravel checks identify raw Blade output (`{!! !!}`) and explicit CSRF middleware removal. Escaped `{{ }}` output and Blade comments are accepted; block `@php` sections are parsed. Symfony checks identify explicit `csrf_protection => false`. WordPress checks recognize escaping helpers, interpolated `$wpdb->prepare()` queries, and nonce verification calls without a token. Dedicated checks have independent `owaspHelper.frameworks.laravel`, `.symfony`, and `.wordpress` switches; shared PHP checks stay active.

Other PHP rules still use bounded patterns, with comments and inline HTML removed and matches starting inside literal strings skipped after a successful parse. Literal credential and policy checks intentionally keep their existing content inspection. Syntax analysis is limited to 1 MiB; invalid or unsupported PHP falls back to existing line checks. Blade raw-output recognition checks its expression separately; it is not a complete Blade compiler. Twig templates and single-expression `@php(...)` directives are not analyzed as PHP.

Input tracking is local and conservative: conditional paths are merged, unknown calls are not trusted as sanitizers, and function scopes are separated. It does not resolve types, imports, cross-file flows, middleware policies, arbitrary validators, closure captures, or every control-flow path. Findings remain review prompts, not proven vulnerabilities. HTML escaping recognition does not establish safety in JavaScript, CSS, URL, or unquoted attribute contexts.

Both Fast Scan and Full Scan now exclude `**/vendor/**` by default. Existing customized exclusion lists keep their values; add this pattern to those lists if desired.
