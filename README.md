# LeakGuard

Cybersecurity & DevTools secret scanner combining **regex rules**, **Shannon entropy**, **SHA-256 deduplication in SQLite**, **`structlog` JSON logging**, **`Hypothesis` property-based tests**, **`Ruff`** linting, and a **FastAPI** web dashboard.

## Architecture

```
Code / Config / Logs
  -> src/scanner.py   (regex rules + Shannon entropy + masking + SHA-256 fingerprint)
  -> src/db.py        (SQLite upsert deduplicated by sha256_hash; zero raw secrets stored)
  -> src/app.py       (FastAPI + structlog JSON logs: /, /health, /scan, /findings, /metrics)
  -> src/static/index.html  (dark-slate scanner dashboard with sample leak demo)
```

## Security Design Choices

- **Zero raw secret storage:** Only masked previews (e.g., `AKI**************LE`) and SHA-256 hashes are returned, logged, or persisted in SQLite.
- **Deduplication:** Repeated leaks increment `hit_count` and update `last_seen` via SQLite `ON CONFLICT(sha256_hash) DO UPDATE`.
- **Property-based testing:** `Hypothesis` fuzzes `scan_text`, `mask_secret`, and `shannon_entropy` with randomized strings.

## Quickstart

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 start.py
```

`start.py` runs `ruff check .`, executes `pytest` (including Hypothesis fuzz tests), starts the API + dashboard on `localhost:8000`, and opens your browser.

## API Endpoints

- `GET /` — LeakGuard scanner dashboard
- `GET /health` — Health check
- `POST /scan` — Scan raw text/logs and store masked deduplicated findings
- `GET /findings` — Deduplicated findings table from SQLite
- `GET /metrics` — Unique secrets, total occurrences, and severity breakdown

## Docker

```bash
docker build -t leakguard .
docker run -p 8000:8000 leakguard
```
