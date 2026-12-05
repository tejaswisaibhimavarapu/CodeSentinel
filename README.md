# CodeSentinel

CodeSentinel audits Python source with Bandit, Ruff, AST checks and credential detection. It combines the findings into one review, records how much of the target each scanner covered, and determines whether the original source meets a configurable policy. The Streamlit workspace and CLI use the same audit engine. Local analysis works without a Gemini key.

A repository can return zero findings because it is clean, because its files were unreadable, or because a scanner failed. CodeSentinel requires evidence of completed coverage before issuing a PASS. It also keeps AI advice and temporary patch verification separate from enforcement on the original source.

## Demonstration

1. Start Streamlit and select **Vulnerable demo → Run audit**. The fixture contains dynamic evaluation, formatted SQL, disabled TLS certificate validation, a synthetic password and an unused import.
2. Open **Findings** to inspect scanner evidence and blocking status. Open **Patches** to see the TLS change, applicability check and static verification. The original audit still shows FAIL.
3. Open **Agent execution** for the actual scanner tool statuses and timings, then download Markdown, JSON or SARIF under **Reports**.
4. Select **Clean demo → Run audit**. It should show PASS with 3/3 scanned files and no findings.

To try the upload path, compress the contents of `examples/vulnerable` or `examples/clean` into one ZIP, select **Upload Python or ZIP**, upload the archive, and run it. These fixtures are intended for static analysis.

![Vulnerable ZIP audit with verified scanner coverage](docs/audit-overview.png)

![Read-only TLS patch with independent static verification](docs/patch-verification.png)

## Install and run

Use Python 3.12. Git is required for Git review only. Install in a virtual environment.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run src/app.py
```

**macOS / Linux**

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m streamlit run src/app.py
```

Streamlit binds to `127.0.0.1:8501` by default. Set `CODESENTINEL_LOCAL_PATHS=1` before starting a trusted local instance to enable filesystem and Git review controls. The default UI accepts uploads and built-in demos. The CLI accepts explicitly selected local paths.

Optional components are in `requirements-optional.txt`. Set `GEMINI_API_KEY` and optionally `GEMINI_MODEL` in your shell, following `.env.example`, then explicitly turn on **Enable Gemini assistance** or use `--ai`. Selected finding metadata and limited, redacted code excerpts can be sent to Gemini for supported proposals. PyPI advisory lookup has its own opt-in and sends exact package names and versions.

## CLI and policy

Activate the virtual environment or replace `python` with its interpreter in these commands.

```sh
python -m src.cli --file examples/clean/query.py
python -m src.cli --file path/to/repository.zip --format json --output audit.json
python -m src.cli --dir examples/vulnerable --format sarif --output audit.sarif
python -m src.cli --dir path/to/checkout --diff --base-ref HEAD~1 --format sarif
python -m src.cli --dir path/to/repo --security-threshold MEDIUM --quality-threshold LOW
python -m src.cli --dir examples/vulnerable --dependency-lookup
python -m src.cli --dir examples/vulnerable --ai
```

| Gate | Exit | Meaning |
| --- | ---: | --- |
| PASS | 0 | Every mandatory source scanner completed across the declared scope and no finding met a blocking threshold. |
| FAIL | 1 | At least one unresolved finding met a blocking threshold. Any incomplete scanner coverage is reported alongside FAIL. |
| ERROR | 2 | The input or command could not be evaluated, such as a missing path, invalid archive or invalid Git baseline. |
| INCOMPLETE | 3 | No blocking finding was collected and mandatory coverage could not be established. |

By default security, secret and dependency findings block at HIGH and above. Ruff undefined names, invalid exports and use-before-assignment, plus Python parser errors, block at HIGH. Other selected Ruff diagnostics are LOW. Use `--quality-threshold OFF` for advisory quality findings. `--require-dependencies` adds applicable advisory coverage to the gate. New report paths are created exclusively to prevent source or report overwrites.

Git review compares readable working-tree Python to a commit baseline using Git blobs and zero-context diffs of temporary snapshots. The review labels affected lines, unchanged lines in changed files and unknown attribution. When baseline scans complete, it separately reports unchanged locations matched to prior findings, rules absent from the baseline file, and new paths with no baseline file. Deleted files are outside the working-tree scan. Exact-content renames can be recognized. A finding’s overlap with changed lines describes its location and does not establish when the vulnerability was introduced. Policy evaluates all findings in changed files.

## Architecture

Python 3.12, Pydantic, Streamlit, Bandit, Ruff, pip-audit, the optional Gemini SDK, pytest, and GitHub Actions.

```mermaid
flowchart LR
  Input["CLI or Streamlit"] --> Coordinator["Audit coordinator and scoped snapshot"]
  Coordinator --> Security["Security · AST and Bandit"]
  Coordinator --> Quality["Quality · Ruff"]
  Coordinator --> Secrets["Secret detection"]
  Coordinator --> Dependencies["Dependency inventory and opt-in PyPI lookup"]
  Security --> Triage["Triage and evidence correlation"]
  Quality --> Triage
  Secrets --> Triage
  Dependencies --> Triage
  Triage --> Policy["Deterministic policy"]
  Triage --> Remediation["Guidance and restricted proposals"]
  Policy --> Remediation
  Remediation --> Verifier["Independent structure checks and rescan"]
  Verifier -->|Bounded feedback| Remediation
  Policy --> Report["Audit report"]
  Verifier --> Report
```

| Stage | Mode | Responsibility |
| --- | --- | --- |
| Audit coordinator | Deterministic | Validate input, build a bounded source snapshot and schedule independent scans in parallel. |
| Security analysis | Deterministic | Resolve common lexical bindings, parse Python and scan the snapshot with Bandit. Report rule, CWE where applicable, location and confidence. |
| Code quality | Deterministic | Run isolated Ruff correctness and maintainability checks, including unused imports and variables, exception handling and McCabe complexity greater than 10. |
| Secret detection | Deterministic | Find supported credential patterns and produce masked evidence. |
| Dependency risk | Deterministic, optional network | Inventory manifests and use pip-audit to check exact direct PyPI pins when enabled. Report unsupported declarations and failed advisory coverage. |
| Triage | Hybrid | Conservatively correlate overlapping findings. Gemini may attach separate advisory risk and explanation fields. |
| Policy | Deterministic | Evaluate actual coverage and original scanner severities against configured thresholds. |
| Remediation | Hybrid | Provide manual guidance, propose a local TLS verification edit, and optionally request constrained Python substitutions from Gemini. |
| Independent verification | Deterministic | Check the authorized edit, replay the exported patch against original bytes, then rescan the candidate. |

Stable identifiers derive from scanner, rule, relative path and location. Merged findings retain the contributing rules, scanner severities and confidence. Similar findings in different files remain individually reviewable. SARIF uses rule IDs, relative URI-encoded paths and finding fingerprints.

## Patch verification and trust boundaries

The verifier accepts one same-line edit at the reported location. It checks declarations and statement structure and constrains the AST change to supported transformations: TLS certificate verification, simple SQLite value binding, and replacing dynamic evaluation with an already imported parser. SQLite proposals require a recognized constructor, cursor provenance or a resolvable SQLite type annotation. They preserve the count and order of plain-name values in a simple SELECT with equality predicates and use SQLite qmark placeholders. Other drivers and dynamic query shapes receive manual guidance. Type annotations provide static evidence and can differ from the runtime object.

**Applicability** means the exported binary diff was replayed against the captured original bytes in a controlled temporary directory and reproduced the intended candidate. The downloadable bytes preserve the text encoding, BOM, line endings and missing final newline where supported. The JSON report exposes those bytes in `patch_bytes_b64`. The on-screen preview is for reading. Downloads require both applicability and successful static verification.

**Static verification** means the targeted rule disappeared on the edited line, the required scanners completed, and the comparison detected no new security or blocking quality findings. Behavioural verification is reported separately as **not performed**. Review every proposal before applying it, especially when the target changed after the scan or the repository applies its own line-ending conversions. A new audit of the changed repository is required to clear the original finding.

**Agent traces** count actual provider requests and distinguish skipped work, rejected responses, request failures and accepted responses. Scripted test calls are labeled as mock. The patch view displays the outcome and the feedback from each verification attempt when a retry occurs.

- Submitted code, file names, scanner output and AI responses are untrusted inputs. Target code is parsed and compiled for syntax checks. There is no automatic execution of uploaded code, generated tests, Git hooks or target dependency installation.
- The default budgets are 250 retained sources and manifests, 256 KB per file, 4 MB of analyzed content, 4,000 visited entries, 12 MB compressed ZIP size, 24 MB expanded ZIP size, a 60-second audit budget and 20 seconds per scanner subprocess. Traversal excludes VCS, environments, caches and common dependency and build directories. ZIP members are read in memory, and unsafe paths, links and archive collisions are rejected.
- Recognized secrets include selected AWS, Google and GitHub token formats, JWT-shaped tokens, common credential assignment names, PEM private keys and credentials in supported database URLs. Raw matches stay in the current process and scanner snapshots as needed for analysis and are masked from reports and advice. Files with detected secrets or incomplete scanner coverage are excluded from provider excerpts. Detection is heuristic. Unrecognized, split, encoded or unusual credentials may escape detection, so use local mode for sensitive repositories.
- Target Ruff settings and Bandit suppression comments do not govern the audit. Git uses baseline-plumbing reads and computes line ranges on neutral snapshots. The local filesystem is assumed stable during ingestion. The app is designed for trusted local operation.
- Dependency lookup supports exact direct PyPI pins in `requirements.txt` and `requirements-*.txt`. Unpinned declarations, extras, markers, URLs, mixed manifests and lockfiles may leave coverage incomplete. Results reflect the advisory service response and are not a complete dependency graph.
- AST name resolution covers common module, class and function bindings, closures, direct imports, aliases, and global and nonlocal declarations. Conditional imports, runtime attribute changes and reflective calls can remain unresolved. Bandit may still flag a locally shadowed name under its own rules.
- Empty Python files are listed as skipped and do not spend the retained-file or analyzed-byte budgets. ZIP members are visited in filename order. A scope consisting entirely of empty files remains INCOMPLETE.
- A readable empty Git baseline contains zero prior findings. New lines can be attributed normally, while a baseline blob retrieval or decode failure still limits coverage.

## Verification and evaluation

```sh
python -m pip install -r requirements-dev.txt
python -m ruff check src scripts tests
python -m pytest -q
python -m scripts.evaluate
python -m scripts.advisory_evaluation
```

Detection matches hand-labelled `(relative path, line, rule)` keys. The 14-file suite is preserved for comparison. The separate 46-file suite distinguishes mandatory labels from exploratory cases. Unmatched findings count against fixture precision and can include valid diagnostics outside the hand labels. CI fails on a mandatory detection loss, incorrect policy or patch result, incomplete benchmark coverage, or evaluation error. These metrics describe the fixture set.

| Evaluation | Observed |
| --- | --- |
| Detection on 14 fixture files | 7 true positives, 1 false positive, 0 false negatives. Precision 87.5%, recall 100%, F1 0.933. |
| Policy gates | 5/5 expected results. The controlled Git review matched both expected attribution labels. |
| Patch verification | 12/12 expected statuses, including a real statically verified TLS proposal, an unavailable-scanner mock and a newly introduced finding mock. |
| Expanded 46-file suite | 28 matched labels, 9 unmatched findings, 2 exploratory misses. Precision 75.7%, recall 93.3%, F1 0.836. All 28 mandatory labels matched. |
| Scanner comparison | Across B102, B307, B605 and B608, AST found 16/18 labeled locations, Bandit found 10/18, and consolidated results found 16/18. Consolidation removed 10 duplicate rows and retained 4 unmatched Bandit locations. |
| Mocked remediation | Local mode verified the TLS proposal. The scripted provider also produced applicable JSON and SQLite edits after static checks. The SQLite run rejected an incompatible proposal and verified the corrected retry. |

See [PROJECT_COMPLETION_REPORT.md](PROJECT_COMPLETION_REPORT.md) for measurements, environment details and verification boundaries.

After publishing, open **Actions → CodeSentinel checks** and select the push or pull request run. Confirm the lint, tests, fixture evaluation, advisory evaluation and SARIF generation steps passed. Download and inspect the `codesentinel-sarif` artifact. The workflow requires repository read permission and needs no Gemini key.

## Repository layout

| Path | Contents |
| --- | --- |
| `src/` | Streamlit, CLI, coordinator, specialist agents and policy models |
| `src/tools/` | Python parser, patch verifier and scanner accessors |
| `examples/` | Controlled vulnerable and clean demonstration repositories |
| `tests/` | Unit, security regression and AppTest checks |
| `scripts/evaluate.py` | Keyless fixture detection and patch verification benchmark |
| `scripts/expanded_evaluation.py` | Expanded fixture ground truth and scanner comparison |
| `scripts/advisory_evaluation.py` | Reproducible local versus mocked-provider comparison |
| `.github/workflows/audit.yml` | Keyless lint, tests, evaluation and SARIF artifact generation |

Potential extensions include semantic matching across moved or rewritten code, lockfile coverage, and isolated execution of trusted regression fixtures. Apache-2.0 is a candidate open-source license if the project owner chooses to publish under its terms.
