# Adaptive Security Intelligence — Phase 1

**Python AI service** that reads HTTP request/response records from a CSV/Excel file,
classifies each row using a hybrid rule engine + Groq LLM, and outputs structured
JSON reports with WAF rules and developer remediation guidance.

---

## What Phase 1 delivers

| Layer | What runs | When |
|---|---|---|
| **Rule engine** | 30+ regex rules across SQLi, XSS, CMDi, Path Traversal, SSRF, Sensitive Data, Misconfig | Always — every row |
| **Groq LLM** | `llama3-70b-8192` — reasoning, WAF rule, remediation | Only when `rule_score >= LLM_TRIGGER_SCORE` (default 4) |
| **CLI batch** | Process entire CSV in one command, rich terminal output | `python -m cli.main run --file ...` |
| **REST server** | FastAPI with Swagger UI, ready for Phase 2 Node.js | `python -m app.main` |
| **JSON reports** | `summary.json`, `results.json`, `high_risk.json` | Saved per run |

---

## Folder structure

```
phase1/
├── app/
│   ├── main.py                  ← FastAPI app factory
│   ├── models/
│   │   └── schemas.py           ← ALL Pydantic models (AnalyzeRequest / AnalyzeResponse)
│   ├── routes/
│   │   ├── analyze.py           ← POST /analyze  POST /analyze/batch
│   │   └── health.py            ← GET /health
│   ├── services/
│   │   ├── rule_engine.py       ← Layer 1: 30+ regex rules, zero API calls
│   │   ├── llm_service.py       ← Layer 2: Groq LLM structured output
│   │   ├── analyzer.py          ← Orchestrator: fuses rule + LLM, score fusion
│   │   ├── csv_reader.py        ← Reads .csv or .xlsx, yields validated rows
│   │   └── report_writer.py     ← Saves JSON reports to disk
│   └── utils/
│       ├── config.py            ← Pydantic-settings, all env vars
│       └── logging_config.py    ← Structured logging setup
├── cli/
│   └── main.py                  ← Typer CLI with Rich terminal output
├── tests/
│   ├── conftest.py
│   ├── test_rule_engine.py      ← 20 unit tests, zero API calls
│   └── test_analyzer.py         ← 6 integration tests, LLM mocked
├── sample_data/
│   └── requests.csv             ← 20 realistic rows covering all attack types
├── requirements.txt
├── pytest.ini
└── .env.example
```

---

## Setup

### 1. Clone and create virtual environment

```bash
git clone <repo>
cd phase1
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env and set your GROQ_API_KEY
# Get a free key at: https://console.groq.com
```

```env
GROQ_API_KEY=gsk_your_key_here
GROQ_MODEL=llama3-70b-8192
LLM_TRIGGER_SCORE=4
OUTPUT_DIR=./reports
```

### 3. Run tests (no API key needed)

```bash
pytest tests/ -v
# Expected: 26 passed
```

---

## Usage

### CLI — batch process a CSV file

```bash
# Full analysis (rules + LLM for high-risk rows)
python -m cli.main run --file sample_data/requests.csv
python -m cli.main run --file sample_data/requests_700.csv


# Rules only — free, instant, no API key needed
python -m cli.main run --file sample_data/requests.csv --no-llm

# Custom output directory
python -m cli.main run --file sample_data/requests.csv --output ./my_reports

# Show current config
python -m cli.main info
```

**Terminal output:**

```
┌─────────────────────────────────────────────────────────┐
│  Adaptive Security Intelligence — Phase 1               │
│  File: sample_data/requests.csv  |  LLM: Groq llama3-70b│
└─────────────────────────────────────────────────────────┘

Processing 20 rows...
Analyzing rows... ━━━━━━━━━━━━━━━━━ 100%  20/20

╭─ Analysis Results ──────────────────────────────────────╮
│  #  URL                   Attack Type     Score  Risk    │
│  1  /api/users/login      SQL Injection   9      CRITICAL│
│  3  /api/search           No Threat       1      INFO    │
│  4  /api/comments         XSS             8      HIGH    │
│ ...                                                      │
╰─────────────────────────────────────────────────────────╯
```

### CSV format

Your CSV needs exactly these columns (header row required):

| Column | Required | Example |
|---|---|---|
| `url` | ✅ | `http://localhost:3000/api/login` |
| `method` | ✅ | `POST` |
| `response_code` | ✅ | `200` |
| `payload` | ❌ | `username=admin' OR 1=1` |
| `response_body` | ❌ | `{"token":"eyJ..."}` |

Column names are case-insensitive. Extra columns are ignored.
Both `.csv` and `.xlsx` files are accepted.

---

### REST server — manual testing via Swagger

```bash
python -m app.main
# Server starts at http://localhost:8000
# Swagger UI at  http://localhost:8000/docs
```

**Test with curl:**

```bash
# Single record analysis
curl -X POST http://localhost:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "url": "http://example.com/login",
    "method": "POST",
    "payload": "admin'\'' OR 1=1;--",
    "response_code": 200,
    "response_body": "{\"token\":\"eyJhbGci...\"}"
  }'
```

**Response:**

```json
{
  "url": "http://example.com/login",
  "method": "POST",
  "response_code": 200,
  "rule_score": 8,
  "matched_patterns": ["sqli_auth_bypass", "sqli_comment_probe"],
  "is_false_positive": false,
  "risk_score": 9,
  "risk_level": "critical",
  "attack_type": "SQL Injection",
  "confidence": 0.96,
  "reasoning": "Payload contains classic SQL authentication bypass using boolean expression and SQL comment sequence. This is a high-confidence attack attempt.",
  "llm_used": true,
  "waf_rule": {
    "target_zone": "REQUEST_PARAMS",
    "match_type": "REGEX",
    "pattern": "(?i)(\\bor\\b\\s+1=1|--|'\\s*or\\s*'1'='1)",
    "recommended_action": "BLOCK",
    "example_header": "X-WAF-Rule: block-sqli-001"
  },
  "remediation": {
    "root_cause": "User input concatenated directly into SQL query string.",
    "fix_recommendation": "Use parameterized queries or Prisma ORM safe methods.",
    "secure_coding_hint": "Node.js: use prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}` — never string interpolation.",
    "cwe_reference": "CWE-89",
    "owasp_reference": "OWASP A03:2021"
  },
  "analysis_version": "1.0.0"
}
```

---

## Report output

Each CLI run creates a folder under `./reports/`:

```
reports/
└── run_20260415_143022/
    ├── summary.json     ← aggregated stats (totals, by risk level, by attack type)
    ├── results.json     ← every row's full AnalyzeResponse
    └── high_risk.json   ← filtered: risk_score >= 7 only
```

**summary.json example:**

```json
{
  "run_id": "run_20260415_143022",
  "total_analyzed": 20,
  "errors_skipped": 0,
  "average_risk_score": 5.4,
  "high_risk_count": 8,
  "false_positives": 4,
  "llm_calls_made": 12,
  "by_risk_level": {
    "critical": 4,
    "high": 4,
    "medium": 3,
    "low": 5,
    "info": 4
  },
  "by_attack_type": {
    "SQL Injection": 5,
    "No Threat Detected": 4,
    "Cross-Site Scripting (XSS)": 3,
    ...
  }
}
```

---

## Detection coverage

| Attack Type | Rules | Checks |
|---|---|---|
| SQL Injection | 6 | auth bypass, UNION SELECT, blind time, stacked queries, error-based, comments |
| XSS | 6 | script tags, event handlers, javascript: protocol, SVG payloads, DOM sinks, reflected |
| Command Injection | 3 | pipe/semicolon, path execution, backtick |
| Path Traversal | 3 | ../ sequences, URL-encoded, sensitive paths |
| Open Redirect | 2 | URL parameters, Location headers |
| SSRF | 2 | internal IPs, cloud metadata endpoints |
| Sensitive Data Exposure | 4 | JWT tokens, API keys, password fields, stack traces |
| Security Misconfiguration | 3 | SQL errors in responses, debug endpoints, directory listings |

---

## Score fusion formula

```
Final Score = rule_score + clamp(llm_risk_score - rule_score, -2, +3)
```

- Rule engine fires first — always
- LLM can adjust by at most +3 (stronger than rules thought) or -2 (likely FP)
- Final score is clamped to [1, 10]
- LLM only called when `rule_score >= LLM_TRIGGER_SCORE` (saves API credits)

---

## Phase roadmap

| Phase | Status | What's added |
|---|---|---|
| **Phase 1** | ✅ **You are here** | Python server + CSV batch + REST endpoint |
| **Phase 2** | Next | Node.js + Express sends individual requests to `POST /analyze` — no CSV |
| **Phase 3** | Planned | React + TypeScript dashboard consuming Phase 2 Node.js APIs |
| **Phase 4** | Planned | IP tracking + blocking middleware in Node.js |

---

## Environment variables reference

| Variable | Default | Description |
|---|---|---|
| `GROQ_API_KEY` | — | Required for LLM layer. Get free at console.groq.com |
| `GROQ_MODEL` | `llama3-70b-8192` | Groq model to use |
| `LLM_TRIGGER_SCORE` | `4` | Rule score at or above this triggers LLM call |
| `OUTPUT_DIR` | `./reports` | Where JSON reports are written |
| `HOST` | `0.0.0.0` | Server bind host |
| `PORT` | `8000` | Server port |
| `DEBUG` | `false` | Enables debug logging and uvicorn hot-reload |
