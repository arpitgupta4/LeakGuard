# LeakGuard

[![LeakGuard CI](https://github.com/arpitgupta4/LeakGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/arpitgupta4/LeakGuard/actions/workflows/ci.yml)

LeakGuard checks text for possible credentials before a Git commit. Run it from a terminal, enable the repository hook or try the local dashboard with generated examples.

![LeakGuard dashboard showing three synthetic findings and their masked previews](docs/dashboard.png)

## Scan from a terminal

The CLI runs on Python 3.9+ using only the standard library. Run the commands from the repository root.

```sh
python3 -m src.cli README.md src/app.py
python3 -m src.cli --staged
```

The output includes a file name, line number, severity, rule and masked preview. The CLI reads local files without calling a web service or creating a database.

| Exit code | Meaning for a commit |
| --- | --- |
| 0 | Scan finished without critical findings. HIGH and MEDIUM findings appear as warnings. |
| 1 | At least one CRITICAL finding blocked the commit. Check the file, correct it and stage the change again. |
| 2 | The scan could not finish. Check the inputs and Git status before retrying. |

## Enable the pre-commit hook

[Git hooks](https://git-scm.com/docs/githooks#_pre_commit) are configured locally per clone. Check `git config --get core.hooksPath` before enabling this hook. If your project already has a hook, add the staged scan command to it so its existing checks still run.

```sh
git config --local core.hooksPath .githooks
```

The [hook](.githooks/pre-commit) reads the full staged version of each added or changed text file. If a developer stages a key and then deletes it only in the editor, the staged copy still triggers the check. A test creates a temporary Git repository and verifies both directions of partial staging.

The [ignore file](.leakguardignore) accepts a repository-relative filename or shell-style glob per line. Blank lines and lines starting with `#` are ignored. The hook uses the staged ignore list. Keep exemptions narrow since a matching path skips the whole file. The CLI skips binary files containing a NUL byte, deleted files and submodule references in staged mode.

## How the scanner works

```mermaid
flowchart LR
    A[Staged files or file paths] --> B[CLI]
    C[Dashboard] --> D[FastAPI]
    B --> E[Signature and entropy checks]
    D --> E
    E --> F[Masked findings]
    F --> G[CLI exit code]
    F --> H[API response and SQLite counts]
```

- [scanner.py](src/scanner.py) uses regular expressions for AWS access key IDs, GitHub tokens, private key headers, Slack tokens and API keys. Known spans take priority so a matching assignment cannot trigger a second entropy alert for the same token.
- The second pass measures Shannon entropy on candidate strings of at least 24 characters. A value of at least 4.3 bits per character produces a MEDIUM finding. Long encoded text can also meet this rule.
- [cli.py](src/cli.py) reads staged content from the Git index. Only AWS, GitHub and private key header rules currently trigger the CRITICAL policy.
- [app.py](src/app.py) accepts text via `POST /scan`, logs the source label and counts with structlog, and exposes `/findings`, `/metrics` and `/health`.
- [db.py](src/db.py) uses a SHA-256 fingerprint as the SQLite key. Repeated sightings update the hit count and last-seen time. One synthetic scan produced three distinct values. Repeating it added three sightings and zero new values.

## Run the dashboard and tests

Use Python 3.11 for the web app. In VS Code, select the project environment and choose **Run demo and tests** after installation.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python start.py
```

The launcher runs Ruff and pytest before opening [the dashboard](http://127.0.0.1:8000). Choose **Generate Random Sample**, then scan twice. [CI](.github/workflows/ci.yml) covers the CLI, hook, API and SQLite behavior. Hypothesis also checks scanner behavior on generated strings.

```sh
docker build -t leakguard .
docker run --rm -p 127.0.0.1:8100:8000 leakguard
```

The Docker example serves the web app at [port 8100](http://127.0.0.1:8100). The local Git hook runs on the development machine.

## Limits

Use synthetic examples for the demo. The web server receives the full submitted text in memory. The findings database retains masked previews, fingerprints, source labels and metadata. Keep source labels free of sensitive information. A pattern match cannot verify whether a key works. The scanner can miss unsupported formats and local hooks can be bypassed. For a confirmed exposure, follow the provider's [credential remediation process](https://docs.github.com/en/code-security/tutorials/remediate-leaked-secrets/remediating-a-leaked-secret).
