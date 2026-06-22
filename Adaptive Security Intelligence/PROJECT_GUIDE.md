# Project Guide - Adaptive Security Intelligence Phase 1

This guide explains the project from A to Z: what each file is for, how the CLI and API work, how CSV data becomes JSON reports, and which files you edit for each task.

## 1. What This Project Does

This is a Python security analysis service.

It reads HTTP request/response records from a CSV file, checks every row with regex-based security rules, optionally asks a Groq LLM for deeper reasoning, and writes JSON reports.

Main use cases:

- Batch scan CSV traffic logs from the command line.
- Run rule-only analysis without any API key.
- Run hybrid rule + LLM analysis when `GROQ_API_KEY` is configured.
- Start a FastAPI server for `/analyze`, `/analyze/batch`, and `/health`.
- Produce reports for security findings, high-risk issues, WAF rules, and remediation guidance.

## 2. High-Level Data Flow

```text
CSV file
  -> app/services/csv_reader.py
  -> app/models/schemas.py
  -> app/services/analyzer.py
  -> app/services/rule_engine.py
  -> optional app/services/llm_service.py
  -> app/models/schemas.py AnalyzeResponse
  -> app/services/report_writer.py
  -> reports/<run_id>/*.json
```

For the CLI:

```text
python -m cli.main run --file sample_data/requests.csv
  -> cli/main.py
  -> load_csv()
  -> analyze_request()
  -> save_batch_report()
```

For the API:

```text
python -m app.main
  -> FastAPI app
  -> POST /analyze or POST /analyze/batch
  -> analyze_request()
  -> JSON response
```

## 3. Root Files

### `README.md`

Main user-facing documentation. It explains setup, installation, basic usage, CSV format, REST API usage, report format, and common commands.

Use this file when you need a short overview or quick-start instructions.

### `PROJECT_GUIDE.md`

This file. It is the detailed file-by-file guide for understanding the full project.

Use this when you want to know which file is responsible for what.

### `requirements.txt`

Python dependency list.

Important packages:

- `fastapi`: REST API framework.
- `uvicorn`: Runs the FastAPI server.
- `pydantic`: Validates request and response models.
- `pydantic-settings`: Loads environment variables and `.env`.
- `pandas`: Reads CSV and Excel files.
- `groq`: Calls Groq LLM.
- `python-dotenv`: Loads `.env` values.
- `httpx`: HTTP client support.
- `rich`: Pretty terminal tables and panels.
- `typer`: CLI command framework.
- `click==8.1.8`: Compatible CLI parser version for this Typer setup.
- `pytest`: Test runner.
- `pytest-asyncio`: Async test support.

Install everything:

```powershell
pip install -r requirements.txt
```

### `pytest.ini`

Pytest configuration.

Current settings:

- `asyncio_mode = auto`: Allows async tests to run cleanly.
- `testpaths = tests`: Pytest should look inside the `tests/` folder.
- `log_cli = true`: Show logs during tests.
- `log_cli_level = WARNING`: Only show warnings and above during tests.

Run tests:

```powershell
pytest tests/ -v
```

### `.env.example`

Example environment file. Copy it to `.env` if you want local configuration.

Important variables:

- `GROQ_API_KEY`: Groq API key. Required only for real LLM calls.
- `GROQ_MODEL`: Model name, currently `llama3-70b-8192`.
- `HOST`: API host, usually `0.0.0.0`.
- `PORT`: API port, usually `8000`.
- `DEBUG`: Enables reload/debug logging when true.
- `LLM_TRIGGER_SCORE`: Rule score threshold for calling the LLM.
- `OUTPUT_DIR`: Default report directory.

Example:

```env
GROQ_API_KEY=gsk_your_key_here
GROQ_MODEL=llama3-70b-8192
HOST=0.0.0.0
PORT=8000
DEBUG=false
LLM_TRIGGER_SCORE=4
OUTPUT_DIR=./reports
```

## 4. `sample_data/` Folder

This folder stores input CSV files used for CLI testing and demos.

### `sample_data/requests.csv`

Small sample CSV with 20 request/response rows.

Use it for quick testing:

```powershell
python -m cli.main run --file sample_data/requests.csv --no-llm
```

It contains examples like:

- Clean search/product requests.
- SQL injection.
- XSS.
- Path traversal.
- Command injection.
- SSRF.
- Sensitive data exposure.
- Debug endpoint exposure.

### `sample_data/requests_700.csv`

Large generated sample CSV with 700 request/response rows.

Use it for bigger batch testing:

```powershell
python -m cli.main run --file sample_data/requests_700.csv --output ./reports --no-llm
```

It uses the same columns as `requests.csv`:

```csv
url,method,payload,response_code,response_body
```

The generated rows include a repeating mix of clean and suspicious traffic so you can test performance, report generation, and high-risk filtering.

## 5. `cli/` Folder

The CLI is the easiest way to run batch analysis from CSV.

### `cli/__init__.py`

Marks `cli` as a Python package so this command works:

```powershell
python -m cli.main
```

### `cli/main.py`

Main command-line interface.

It uses:

- `typer` for commands and options.
- `rich` for colored terminal output, progress bars, tables, and panels.
- `load_csv()` from `app/services/csv_reader.py`.
- `analyze_request()` from `app/services/analyzer.py`.
- `save_batch_report()` from `app/services/report_writer.py`.

Commands:

```powershell
python -m cli.main run --file sample_data/requests.csv
python -m cli.main run --file sample_data/requests.csv --no-llm
python -m cli.main run --file sample_data/requests.csv --output ./my_reports
python -m cli.main info
```

Main options:

- `--file` or `-f`: CSV or Excel input file.
- `--output` or `-o`: Override output directory.
- `--no-llm`: Disable LLM calls by setting the trigger very high.
- `--verbose` or `-v`: Reserved for fuller output.

Important behavior:

- Reads and validates all rows.
- Skips invalid rows and counts them as errors.
- Runs analysis row by row.
- Prints a result table.
- Prints details for high and critical findings.
- Saves `summary.json`, `results.json`, and `high_risk.json`.

## 6. `app/` Folder

This is the main Python application package.

### `app/__init__.py`

Marks `app` as a Python package.

### `app/main.py`

FastAPI application entry point.

Responsibilities:

- Creates the FastAPI app.
- Adds CORS support.
- Registers routers.
- Starts Uvicorn when run directly.

Run the API server:

```powershell
python -m app.main
```

Then open:

```text
http://localhost:8000/docs
```

Main routes included:

- `/health`
- `/analyze`
- `/analyze/batch`

## 7. `app/models/` Folder

This folder defines typed data structures used everywhere.

### `app/models/__init__.py`

Marks `models` as a Python package.

### `app/models/schemas.py`

Single source of truth for request and response shapes.

Important enums:

- `HttpMethod`: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`.
- `AttackType`: SQLi, XSS, command injection, path traversal, SSRF, clean, and more.
- `RiskLevel`: `critical`, `high`, `medium`, `low`, `info`.

Important models:

- `AnalyzeRequest`: One input record from CSV or API.
- `WafRule`: Suggested WAF rule.
- `BackendRemediation`: Developer fix guidance.
- `AnalyzeResponse`: Full result for one analyzed row.
- `BatchAnalyzeResponse`: Wrapper for batch API output.

CSV columns map to `AnalyzeRequest`:

```text
url -> AnalyzeRequest.url
method -> AnalyzeRequest.method
payload -> AnalyzeRequest.payload
response_code -> AnalyzeRequest.response_code
response_body -> AnalyzeRequest.response_body
```

Large `payload` and `response_body` values are truncated to 2000 characters to avoid huge LLM prompts.

## 8. `app/routes/` Folder

This folder contains FastAPI endpoints.

### `app/routes/__init__.py`

Marks `routes` as a Python package.

### `app/routes/health.py`

Health-check route.

Used to confirm the service is running.

Typical endpoint:

```text
GET /health
```

### `app/routes/analyze.py`

Analysis routes.

Endpoints:

```text
POST /analyze
POST /analyze/batch
```

`POST /analyze`:

- Accepts one `AnalyzeRequest`.
- Calls `analyze_request()`.
- Returns one `AnalyzeResponse`.

`POST /analyze/batch`:

- Accepts a list of `AnalyzeRequest`.
- Maximum batch size is 500.
- Runs analysis concurrently.
- Saves a report to disk.
- Returns `BatchAnalyzeResponse`.

## 9. `app/services/` Folder

This is the core business logic.

### `app/services/__init__.py`

Marks `services` as a Python package.

### `app/services/csv_reader.py`

Reads CSV or Excel files and converts rows into `AnalyzeRequest`.

Responsibilities:

- Accept `.csv`, `.xlsx`, and `.xls`.
- Normalize column names.
- Validate required columns.
- Fill missing optional columns.
- Normalize HTTP method casing.
- Convert blank/NaN/null cells to `None`.
- Yield valid rows.
- Yield row-level errors for invalid rows.

Required columns:

```text
url
method
response_code
```

Optional columns:

```text
payload
response_body
```

Output shape:

```python
(row_number, AnalyzeRequest | None, error_message | None)
```

### `app/services/rule_engine.py`

Rule-based detection layer.

This always runs first and does not call any external API.

It contains:

- `Rule`: Dataclass for one regex rule.
- `RULES`: Registry of all detection rules.
- `RuleResult`: Output from rule scanning.
- `run_rules()`: Main rule engine function.

Attack categories covered:

- SQL Injection.
- Cross-Site Scripting.
- Command Injection.
- Path Traversal.
- Open Redirect.
- SSRF.
- Sensitive Data Exposure.
- Security Misconfiguration.

Scoring:

- Each rule has a score weight.
- Multiple rules can match one request.
- Scores are additive.
- Final rule score is capped at 10.
- Primary attack type is the highest-scoring category.

### `app/services/llm_service.py`

Groq LLM integration layer.

Called only when:

```text
rule_score >= LLM_TRIGGER_SCORE
```

Default threshold:

```text
LLM_TRIGGER_SCORE=4
```

Responsibilities:

- Build a structured security analysis prompt.
- Call Groq with `AsyncGroq`.
- Parse JSON from the LLM response.
- Convert LLM fields back into typed project models.
- Return attack type, risk score, confidence, reasoning, WAF rule, and remediation.

If Groq fails, `analyzer.py` catches the error and falls back to rule-only analysis.

### `app/services/analyzer.py`

Main orchestrator.

This is the heart of the project.

Function:

```python
analyze_request(req: AnalyzeRequest) -> AnalyzeResponse
```

Steps:

1. Run `run_rules()` on URL, payload, and response body.
2. Decide if the LLM should be called.
3. If LLM succeeds, merge rule result with LLM result.
4. If LLM is skipped or fails, create a rule-only result.
5. Attach fallback WAF/remediation for strong rule-only findings.
6. Return one `AnalyzeResponse`.

Risk levels:

```text
9-10 -> critical
7-8  -> high
5-6  -> medium
3-4  -> low
1-2  -> info
```

Score fusion:

```text
final_score = rule_score + llm_adjustment
```

The LLM adjustment is clamped so the LLM can nudge the score but not completely override a strong rule hit.

### `app/services/report_writer.py`

Writes JSON report files.

Function:

```python
save_batch_report(results, errors, run_id=None)
```

Output folder:

```text
OUTPUT_DIR/run_YYYYMMDD_HHMMSS/
```

Files created:

- `summary.json`: Aggregated statistics.
- `results.json`: All analyzed rows.
- `high_risk.json`: Only rows with `risk_score >= 7`.

Summary fields include:

- Total analyzed rows.
- Error/skipped count.
- Average risk score.
- High-risk count.
- False positives.
- LLM calls made.
- Counts by risk level.
- Counts by attack type.

## 10. `app/utils/` Folder

Shared utility code.

### `app/utils/__init__.py`

Marks `utils` as a Python package.

### `app/utils/config.py`

Central configuration file.

Uses Pydantic Settings to load values from:

- Environment variables.
- `.env`.
- Defaults in the class.

Settings:

- `GROQ_API_KEY`
- `GROQ_MODEL`
- `HOST`
- `PORT`
- `DEBUG`
- `LLM_TRIGGER_SCORE`
- `OUTPUT_DIR`

It exposes:

```python
get_settings()
```

`get_settings()` is cached with `lru_cache`, so settings are loaded once and reused.

The `DEBUG` value accepts normal booleans and common mode strings:

- `release`, `prod`, `production` -> false
- `debug`, `dev`, `development` -> true

### `app/utils/logging_config.py`

Sets up logging format and log level.

Uses `DEBUG` from settings:

- `DEBUG=true`: debug logs.
- `DEBUG=false`: info logs.

The CLI and API both use this logging setup.

## 11. `tests/` Folder

Automated tests.

### `tests/__init__.py`

Marks `tests` as a package.

### `tests/conftest.py`

Shared pytest setup.

It clears the cached settings before and after each test so environment changes do not leak between tests.

### `tests/test_rule_engine.py`

Unit tests for `app/services/rule_engine.py`.

These tests are offline and do not need an API key.

They cover:

- SQL injection.
- XSS.
- Command injection.
- Path traversal.
- Sensitive data exposure.
- SSRF.
- Scoring behavior.
- Clean request behavior.

### `tests/test_analyzer.py`

Integration-style tests for `app/services/analyzer.py`.

These verify:

- Clean requests return clean/info.
- SQL injection becomes high risk.
- XSS is detected.
- Response-body SQL errors are detected.
- Analyzer output has required fields.
- Fallback WAF rules are generated when appropriate.

The LLM path is mocked or allowed to fail gracefully, so tests can run without a valid Groq key.

Run all tests:

```powershell
pytest tests/ -v
```

## 12. `reports/` and `my_reports/` Folders

These folders contain generated output from CLI or API batch runs.

They are not source code.

### `reports/`

Default output folder when `OUTPUT_DIR=./reports`.

Example:

```text
reports/run_20260503_161107/
```

### `my_reports/`

Custom output folder created when you run:

```powershell
python -m cli.main run --file sample_data/requests.csv --output ./my_reports
```

Example:

```text
my_reports/run_20260503_155018/
```

Each run folder contains:

```text
summary.json
results.json
high_risk.json
```

### `summary.json`

Small overview of the whole batch.

Use it for dashboards, quick stats, and summary reporting.

### `results.json`

Full list of all analyzed rows.

Use it when you need every finding, including clean/info rows.

### `high_risk.json`

Filtered list of only high and critical rows.

Use it for triage, alerts, remediation work, or WAF rule review.

## 13. Generated and Local-Only Folders

### `.venv/`

Python virtual environment.

Contains installed dependencies and local Python executables.

Do not edit this folder manually.

### `.pytest_cache/`

Pytest cache folder.

Generated automatically by pytest.

Safe to delete if needed.

### `__pycache__/`

Python bytecode cache folders.

Generated automatically when Python imports modules.

Safe to delete if needed.

### `{app/`

This folder appears in the workspace but is not part of the normal project structure.

It looks like an accidental generated folder. If it contains no useful source files, it can be ignored.

## 14. Common Commands

Install dependencies:

```powershell
pip install -r requirements.txt
```

Run tests:

```powershell
pytest tests/ -v
```

Run small CSV without LLM:

```powershell
python -m cli.main run --file sample_data/requests.csv --no-llm
```

Run 700-row CSV without LLM:

```powershell
python -m cli.main run --file sample_data/requests_700.csv --output ./reports --no-llm
```

Run CSV with LLM enabled:

```powershell
python -m cli.main run --file sample_data/requests.csv --output ./my_reports
```

Show current config:

```powershell
python -m cli.main info
```

Start API server:

```powershell
python -m app.main
```

Open Swagger:

```text
http://localhost:8000/docs
```

## 15. When To Edit Which File

Edit `sample_data/*.csv` when:

- You want different test traffic.
- You want more attack examples.
- You want bigger batch input.

Edit `app/services/rule_engine.py` when:

- You want to add or tune regex rules.
- You want to change rule scores.
- You want new attack categories to be detected by rules.

Edit `app/services/analyzer.py` when:

- You want to change final scoring.
- You want to change when WAF/remediation is attached.
- You want to change LLM fallback behavior.

Edit `app/services/llm_service.py` when:

- You want to change the LLM prompt.
- You want to change Groq model behavior.
- You want to parse a different LLM response format.

Edit `app/services/csv_reader.py` when:

- You want to support new input file formats.
- You want to add required or optional CSV columns.
- You want different row validation behavior.

Edit `app/services/report_writer.py` when:

- You want different report files.
- You want more summary fields.
- You want to change the high-risk filter.

Edit `cli/main.py` when:

- You want new CLI commands.
- You want new command-line flags.
- You want to change terminal output.

Edit `app/routes/analyze.py` when:

- You want new API endpoints.
- You want to change batch API limits.
- You want different API response behavior.

Edit `app/models/schemas.py` when:

- You want to add or rename request/response fields.
- You want new enums or validation rules.
- You want the API, CLI, and reports to share a new structure.

Edit `app/utils/config.py` when:

- You want a new environment variable.
- You want to change default settings.
- You want to change config parsing.

Edit `tests/` when:

- You add new detection logic.
- You fix a bug.
- You want coverage for a new attack type.

## 16. Important Notes

- Use `--no-llm` when you do not have a valid Groq API key.
- If LLM calls fail, the analyzer falls back to rule-only results.
- `high_risk.json` only includes rows where `risk_score >= 7`.
- `results.json` includes every processed row.
- The CLI reads CSV/Excel files; the API reads JSON request bodies.
- `AnalyzeRequest` and `AnalyzeResponse` are shared by both CLI and API.
- Reports are timestamped, so every run creates a new folder.
- The current test suite should pass with `26 passed`.

## 17. Quick Mental Model

Think of the project as five layers:

```text
Input layer      -> CSV reader or FastAPI route
Validation layer -> Pydantic schemas
Detection layer  -> rule engine
Reasoning layer  -> optional Groq LLM
Output layer     -> terminal table + JSON reports
```

That is the whole system.

