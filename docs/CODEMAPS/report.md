# Report Codemap (`strix/report`)

Generated: 2026-12-22

**Purpose:** turns what the agents filed into the run's artefacts: the Markdown report, HTML, SARIF, DOCX and PDF exports, `run.json`, plus the CVSS 4.0, OWASP/CWE mapping, duplicate detection, attack chains, coverage gaps and LLM usage/cost accounting.

**Entry Points:** `ReportState` (`strix/report/state.py`), `write_html_report` and `render_html_report` (`strix/report/html_report.py`), `write_sarif_report` (`strix/report/sarif.py`), `render_docx` (`strix/report/docx_report.py`), `load_run` (`strix/report/run_data.py`)

## Architecture

```
agents file findings -> tools/reporting/tool.py -> ReportState (state.py)
                                                    |  dedupe.check_duplicate (LLM judge, optional)
                                                    |  cvss_rating / cvss4 (scores)
                                                    v
                                          run directory (amberowl_runs/<run>/; older runs in strix_runs/<run>/)
                                            writer.py   run.json, Markdown, retest, compliance,
                                                        attack chains, authz matrix, anomalies, app model
                                            html_report.py   report.html (on every save)
                                            sarif.py    findings.sarif
                                            usage.py    LLMUsageLedger -> cost in run.json
                                                    |
                                          interface/report_cli.py  (strix report --format html|pdf|docx)
                                          interface/viewer/        (reads the same run directory)
```

## Key Modules

| Module | Purpose | Key symbols |
|--------|---------|-------------|
| `state.py` | Owns the run's report state and writes artefacts; rolls back on error | `ReportState`, `ReportRollbackError`, `get_global_report_state`, `set_global_report_state`, `openrouter_stream_cost` |
| `writer.py` | Safe writers for each artefact and Markdown escaping; the facts line of a finding in plain text | `write_run_record`, `write_executive_report`, `write_retest`, `write_compliance`, `write_attack_chains`, `write_authz_matrix`, `write_anomalies`, `write_app_model`, `neutralize_html`, `csv_safe`, `finding_facts`, `render_vulnerability_md` |
| `run_data.py` | Reads a run directory into one object | `RunData`, `load_run` |
| `runs.py` | Lists runs for resume and the viewer | `RunSummary`, `list_run_summaries` |
| `html_report.py` | Self-contained HTML report; optional operator notes per finding or for the scan (`SCAN_NOTE`) | `render_html_report`, `write_html_report`, `ReportDataError`, `SCAN_NOTE` |
| `sarif.py` | SARIF 2.1.0 export | `build_sarif_report`, `write_sarif_report`, `write_sarif`, `build_sarif_document` |
| `docx_report.py` | Fills a user DOCX template; `notes` and `notes_paragraphs` per finding and for the scan, empty unless notes are passed | `render_docx`, `build_template_context`, `export_docx`, `labels_for`, `DocxTemplateError` |
| `cvss4.py` | CVSS 4.0 vector scoring | `score_cvss4`, `format_cvss4` |
| `cvss_rating.py` | Selects the CVSS version (`--cvss-version`, `STRIX_CVSS_VERSION`), validates rationale | `set_cvss_version`, `get_cvss_version`, `validate_rationale`, `vector_values` |
| `compliance.py` | OWASP and CWE mapping | `map_finding`, `build_compliance_document`, `render_compliance_markdown`, `cwe_number` |
| `attack_chains.py` | Validates and renders linked findings | `validate_chain`, `cap_untested_severity`, `build_attack_chain_document`, `render_attack_chains_markdown` |
| `dedupe.py` | Duplicate detection (LLM judge, dependency and endpoint checks) | `check_duplicate`, `resolve_dedupe_model`, `normalize_endpoint` |
| `coverage.py` | Finds skills and agents with no coverage entries | `read_agent_graph`, `agents_from_graph`, `skill_coverage_gaps` |
| `usage.py` | Per-model token and cost ledger | `LLMUsageLedger`, `ProviderUsage` |
| `pricing.py` | Maps a model id to LiteLLM price data | `resolve_litellm_model` |
| `__init__.py` | Lazy re-exports (avoids import cost) | `ReportState`, `check_duplicate` |

## Data Flow

1. `create_vulnerability_report` (`strix/tools/reporting/tool.py`) validates the finding, scores CVSS, checks cited `oast_tags` and `authz_request_ids` (`tools/reporting/machine_evidence.py`, keeping what checks out; `tools/reporting/evidence_links.py` adds the proving `diff_replay` replay to `http_exchange_ids`, closes the coverage row `diff_replay` opened, and leaves one open row while cited callback tags have not fired), and asks `check_duplicate` whether it repeats an earlier one. `report/machine_evidence.py` renders the kept items in the Markdown and SARIF output.
2. `ReportState` stores the finding, updates `run.json` and rewrites `report.html`; on failure it rolls back (`ReportRollbackError`).
3. At the end of the scan, `writer.py` functions write the Markdown report and the side documents (compliance, attack chains, retest, authz matrix, anomalies, app model).
4. `LLMUsageLedger` (held by `ReportState`) totals per-model usage and cost into `run.json`.
5. `strix report` reloads the run with `load_run` and writes HTML, SARIF, DOCX or PDF on demand. The web GUI's download (`web/export.py`) builds the same HTML, DOCX and PDF in memory, and passes the operator's notes only when the operator asks for them. The PDF renderer is in `viewer/report_pdf.py` and takes the same notes argument.

## Fork Features Here

- **CVSS 4.0 and version switch:** `cvss4.py`, `cvss_rating.py` (`--cvss-version`).
- **OWASP and CWE mapping:** `compliance.py`.
- **Duplicate detection:** `dedupe.py` (`STRIX_DEDUPE_MODEL`, `STRIX_DEDUPE_REASONING_EFFORT`).
- **Attack chains:** `attack_chains.py`.
- **Coverage gaps:** `coverage.py`.
- **Retest report:** `writer.write_retest`, `strix/core/retest.py`.
- **Operator notes in reports:** `html_report.py`, `docx_report.py`, `viewer/report_pdf.py` take an optional `notes` mapping (by finding id, or `SCAN_NOTE`). The CLI passes none. Notes are stored by `web/review.py`, outside the run folder (see [ADR-0015](../adr/0015-operator-notes-live-outside-the-run-folder.md)).
- **DOCX templates and PDF encryption:** `docx_report.py` (`--template`, `--strict`); the PDF is built in `strix/interface/viewer/report_pdf.py`; `strix report --format pdf` encrypts it with AES-256 (`encrypt_pdf`, `--no-encrypt` turns that off), while the viewer's download is not encrypted.
- **Report language:** `STRIX_REPORT_LANGUAGE` and `--report-language` (normalised in `strix/core/report_language.py`).
- **Cost accounting:** `usage.py`, `pricing.py` (`STRIX_LLM_INPUT_COST_PER_MTOK` and related overrides).

## External Dependencies

- `markdown-it-py` - Markdown rendering for HTML and DOCX
- `docxtpl` (with Jinja2) - DOCX template fill in `docx_report.py`
- `litellm` - model price table for `pricing.py`
- `pydantic` - `ProviderUsage` model

## Related Areas

- [tools.md](tools.md) - the reporting tool that files findings
- [core.md](core.md) - run hooks and the usage that the ledger totals
- [interface.md](interface.md) - `strix report` and the viewer
- [INDEX.md](INDEX.md)
