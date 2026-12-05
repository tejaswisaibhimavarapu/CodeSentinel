# CodeSentinel final verification report

Validated on 30 November 2026 using Windows, Python 3.12, portable Git, and headless Chrome. The previous release archive was retained as the comparison baseline. All five reported defects were reproduced against its extracted source before the corrected version was tested.

## Targeted coverage follow-up

Both coverage defects were reproduced before the code change. With one retained-file slot, a two-entry ZIP was PASS with the empty file first and INCOMPLETE with it last. The reversed archive counted two eligible files. Both orders now return PASS and account for one eligible and scanned Python file. The same ordering fix applies to bounded directory ingestion. Coverage remains incomplete when the limit excludes real source or an invalid encoding prevents decoding.

A clean edit to a tracked empty baseline previously returned INCOMPLETE and reported a baseline-read limitation. It now returns PASS. A blocking finding on the corresponding vulnerable edit returns FAIL with complete coverage and is labeled **changed line** and **rule absent in base file**. An unavailable blob continues to produce a coverage limitation. The tests also retain the existing nonempty Git baseline comparison. [Scope intake and Git handling](src/scope.py) · [Coverage regressions](tests/test_release_regressions.py)

**Final Windows run.** `python -m pip check`, `python -m ruff check src scripts tests`, and `python -m pytest -q -rs` each exited 0. The suite completed in **160.10 s** with **103 passed and 1 skipped**. The skip was the Windows filesystem symlink test, which requires additional OS privileges. The twelve new cases check both ZIP orders, multiple blank markers, an all-empty ZIP, genuine exhaustion in both orders, undecodable and invalid source, the bounded directory path, and an empty or unavailable Git baseline.

`python -m scripts.evaluate` and `python -m scripts.advisory_evaluation` exited 0. The original 14-file suite returned **7 matches, 1 unmatched finding and 0 misses** with **F1 0.933** in **3.17 s**. The 46-file suite returned **28 matches, 9 unmatched findings and 2 exploratory misses** with **F1 0.836** in **7.50 s**. All **28 mandatory labels** and **12 patch outcomes** matched. The standalone module `python -m scripts.expanded_evaluation` has no command entry point. A direct call to `expanded_evaluation()` exited 0 and independently confirmed the same findings and complete coverage. The benchmark fixtures and labels were unchanged.

The CLI returned **0** for clean, **1** for vulnerable, **2** for a missing file and **3** for an empty file. The clean CLI audit generated SARIF 2.1.0. Streamlit started successfully, and headless Chrome verified both ZIP uploads, search, patch preview and download, state clearing and redacted downloads in all three report formats. Both uploads had 3/3 coverage. Hosted Actions and live Gemini were outside this verification. The earlier evaluation and timings below are retained for comparison.

## Before and after

| Defect | Previous release | Corrected version | Relevant source |
| --- | --- | --- | --- |
| Lexical scope changed the audit gate | A benign control containing the target operation was FAIL. Adding an unrelated function parameter changed it to PASS with complete coverage. | Both forms are FAIL with complete coverage. A legitimately shadowed parameter produces no AST evidence and passes the default gate even though Bandit may report MEDIUM. | [Lexical bindings](src/tools/bindings.py), [AST analysis](src/tools/ast_parser.py) |
| Verified diff failed to apply | Latin-1 proposal was static verified, but Git applicability exited 1. | The exported bytes pass Git applicability. The round-trip controls also covered UTF-8 LF, CRLF, UTF-8 BOM, non-ASCII comments, a missing final newline and stale or unsupported input. | [Scope and original bytes](src/scope.py), [Byte export](src/tools/patch_bytes.py), [Verifier](src/tools/patch_verifier.py) |
| SQLite proposal used an incompatible style | The mocked proposal with a non-SQLite placeholder was static verified. The earlier controlled SQLite check raised an error. | The same proposal is rejected. Qmark replacements require SQLite evidence and exactly ordered value bindings. A trusted in-memory SQLite fixture returned the expected rows for a two-parameter transformation. | [SQLite checks](src/tools/sql_binding.py), [Remediation selection](src/remediation.py) |
| Missing detections left CI green | Synthetic results with seven misses and zero detections yielded exit 0 while other checks were green. | The same regression yields exit 1. The evaluation exits 2 on errors. Tests also cover missing mandatory expanded labels and wrong policy or patch outcomes. | [Acceptance logic](scripts/evaluate.py), [GitHub Actions](.github/workflows/audit.yml) |
| Missing credentials resembled an AI success | No requests, but both triage and remediation displayed success with an AI-assisted label. | No requests, local execution, provider skipped and deterministic fallback. A response accepted from the test double is labeled mock. | [Provider](src/advisory.py), [Trace aggregation](src/orchestrator.py), [Reports](src/state.py), [Streamlit](src/app.py) |

**Additional defect found during public archive evaluation.** Empty package markers caused incomplete coverage in both public inputs even though every nonempty Python file was scanned. Empty Python files now appear as explicit, out-of-scope skips. An entirely empty audit still returns INCOMPLETE. The public outcomes changed from FAIL with partial coverage to FAIL with complete coverage for ItsDangerous, and from INCOMPLETE to PASS with complete coverage for MarkupSafe. [Scope ingestion](src/scope.py) · [Regression tests](tests/test_release_regressions.py)

## Tests and execution

| Command or workflow | Exit and result |
| --- | --- |
| `python -m pip check` | 0. No broken requirements. |
| `python -m ruff check src scripts tests` | 0. All checks passed. |
| `python -m pytest -q -rs` | 0. 91 passed, 1 skipped in 80.31 s. The Windows filesystem symlink test requires additional OS privileges. ZIP link rejection was exercised. |
| `python -m scripts.evaluate` | 0. Original and expanded evaluation, scanner comparison and 12 patch cases matched CI criteria. |
| `python -m scripts.advisory_evaluation` | 0. Local and mocked workflows matched the documented rubric. |
| `python -m src.cli` | Clean 0, vulnerable 1, missing file 2, and empty file 3. The clean audit produced SARIF 2.1.0 with PASS. |

The tests exercised provider opt-in, missing credentials, rejected structured responses, row and target validation, mocked authentication, quota and timeout failures, local fallback, submission of untrusted source comments, secret withholding, archive traversal and expansion bounds, destructive edits, and scanner failures. Git independently checked and applied the generated test patches in controlled directories. The tests compared the resulting bytes to the intended edits and confirmed that CodeSentinel itself did not alter the originals.

Headless Chrome ran the actual Streamlit app on localhost. The vulnerable and clean ZIPs returned FAIL and PASS respectively with 3/3 coverage. Finding search, binary patch download, the new applicability label, the provider request count, and JSON, Markdown and SARIF downloads were verified. The synthetic credential stayed absent from the downloads, successive results did not retain old findings, and no uncaught page errors were observed. The two refreshed screenshots are in the README. AppTest covered timeout, invalid-path and state-transition cases.

## Fixture evaluation

A detection is matched once by relative path, line and normalized rule. Raw scanner duplicates count once for the matching metrics. These ground-truth labels describe the intended fixture findings. An unmatched result is included in the false-positive count for this rubric and can be a valid ancillary diagnostic outside the hand labels. The expanded suite permits exploratory misses and requires every mandatory label. It also checks complete coverage and the expected policy decisions. CI explicitly fails on mandatory detection loss, unexpected gate or patch results, incomplete fixture coverage, or evaluation errors.

| Suite | Files | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Original, preserved | 14 | 7 | 1 | 0 | 87.5% | 100% | 0.933 |
| Expanded | 46 | 28 | 9 | 2 | 75.7% | 93.3% | 0.836 |

All 28 mandatory expanded locations matched. The exploratory misses were a conditional import alias and a reflective lookup. Original gates matched 5/5 expectations, expanded gates matched 3/3, and the real Git baseline comparison matched both expected attribution labels. The original case list and the expanded case list are maintained separately. [Original evaluation](scripts/evaluate.py) · [Expanded ground truth](scripts/expanded_evaluation.py)

Expanded category counts (TP / FP / FN) were security **23 / 4 / 2**, secrets **2 / 1 / 0**, and quality **3 / 4 / 0**. Total local latency was **1.36 s** for the 14-file suite, **3.64 s** for the 56-file replicated timing control, and **2.99 s** for the expanded suite. On the comparable security subset, AST parsing and rule checks took **5.48 ms**, the standalone Bandit subprocess took **719 ms**, and the complete consolidated audit took **2,985 ms**. No fixture benchmark made provider requests.

### Scanner comparison on a common security subset

The comparison limits all three systems to the four rules implemented by the custom AST scanner: B102, B307, B605 and B608. Bandit runs separately on the same 46 source files. Consolidated latency includes the whole audit, including other scanners and patch verification. The project’s contribution on this dataset is preserving rule evidence, merging overlap, and enforcing policy from one report. The custom AST scanner had the highest measured precision on this subset.

| Method | TP | FP | FN | Precision | Recall | Files |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Custom AST | 16 | 0 | 2 | 100% | 88.9% | 46 |
| Standalone Bandit | 10 | 4 | 8 | 71.4% | 55.6% | 46 |
| Consolidated report | 16 | 4 | 2 | 80.0% | 88.9% | 46 |

The comparison found 10 shared locations, six AST-only locations and four Bandit-only locations. Normalization reduced 30 raw scanner rows to 20 consolidated rows. All four Bandit-only locations were outside the hand labels. The relevant latency and coverage figures are from the local fixture experiment and do not establish a general scanner ranking.

## Patch evaluation and agent feedback

All 12 original patch cases matched their expected statuses. Five encoding and newline controls also passed the independent Git byte-round-trip tests. Patch applicability, static verification and behavioural verification are separate fields. An applicability result refers to the captured bytes. A new repository version, working-tree attributes or other local Git settings can affect manual application.

The scripted advisory comparison checked three controlled cases. The rubric checks whether the guidance targets the labeled operation, the accepted edit matches the expected transformation, the export is applicable, rescans report no new findings, and the policy and original lifecycle persist. It records the elapsed time, the number of requests and the actual verification outcomes. The explanations are supplied by test doubles. This experiment evaluates integration and coordination.

| Finding | Local result | Mocked-provider result | Requests, local / mock | Latency, local / mock |
| --- | --- | --- | ---: | ---: |
| TLS configuration | Static verified and applicable | Same deterministic patch with accepted advisory triage | 0 / 1 | 1.20 / 1.13 s |
| Dynamic evaluation | Manual guidance | JSON parser edit static verified and applicable | 0 / 3 | 0.52 / 1.20 s |
| SQLite binding | Manual guidance | Incompatible proposal rejected, corrected proposal static verified and applicable | 0 / 3 | 0.53 / 1.13 s |

Neither mode cleared the original gate. The accepted patches introduced no new scanner findings in these fixtures. Request timing was passed through the configured 0.5–8 second window, and edit requests contained bounded context. Mock timings exclude real service latency.

The SQLite sequence was **proposal rejected → rejection feedback returned → correction received → static verification and applicability passed**. The remediation trace recorded two patch requests and one retry, and the original finding remained HIGH, open and blocking. A zero-retry test stopped after the first proposal. No credentials were configured for a live Gemini test. Provider behaviour was verified with mocks and the SDK configuration was inspected from source. Arbitrary repository execution and general behavioural equivalence remain outside the audit scope. [Advisory evaluation](scripts/advisory_evaluation.py)

## Public source samples

The source ZIPs came from the versioned upstream GitHub tags. Only CodeSentinel ran. Neither repository’s code or dependencies were executed, and neither source tree was sent to an AI provider. There is no independent ground truth for these inputs, so findings counts and coverage are reported without accuracy estimates.

| Public source | Discovered files | Analyzable Python | Scanned | Security / quality / credential-pattern / dependency | Correlated | Gate | Time |
| --- | ---: | ---: | ---: | --- | ---: | --- | ---: |
| [ItsDangerous 2.2.0](https://github.com/pallets/itsdangerous/releases/tag/2.2.0) | 60 | 14 | 14 | 60 / 5 / 8 / 0 | 0 | FAIL | 1.84 s |
| [MarkupSafe 3.0.2](https://github.com/pallets/markupsafe/releases/tag/3.0.2) | 53 | 10 | 10 | 52 / 1 / 0 / 0 | 0 | PASS | 1.56 s |

All mandatory scanners completed in both final scans and there were zero provider requests. Manual inspection confirmed that the ItsDangerous B324 report points to a SHA-1 helper in the signing module. Its security impact was not established by this scan. The MarkupSafe B704 example points to an expected-value construction inside an escaping test. This is useful triage context and does not establish a production vulnerability. To reproduce, download the tag archives and run `python -m src.cli --file <archive.zip> --format json` without external lookup flags.

## Release boundary

Installed the unchanged pinned development requirements in a fresh project-local Python 3.12 virtual environment. The install and dependency check exited 0. The clean keyless CLI also exited 0 in that environment. A sandboxed PyPI connection reset on the first attempt and the approved retry succeeded.

The workflow requests repository read permission and generates SARIF in a keyless job. Hosted GitHub Actions remain unverified. After publication, open **Actions → CodeSentinel checks**, select the relevant push or pull request run, and confirm lint, tests, both evaluation commands and SARIF generation passed. Inspect the downloaded `codesentinel-sarif` artifact. This cycle leaves remote repositories unchanged.

The final release file is `codesentinel-public-release.zip`. Run `python -m scripts.release --verify` from the workspace to compare archive members and per-file SHA-256 hashes. The package includes source, tests, evaluation fixtures, documentation and the refreshed browser screenshots. It excludes local virtual environments, public sample downloads, private sources, caches and prior releases.

**Decision.** Suitable as a keyless local portfolio release with a narrow, auditable AI-assisted path. Live Gemini behaviour, arbitrary automated patch execution and comprehensive vulnerability detection remain outside the verified claims.
