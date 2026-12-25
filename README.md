# LocalVulnAI

<p align="center">
  <strong>Local AI-powered vulnerability scanner</strong><br/>
  Patterns + optional Ollama · Beautiful CLI · CI-ready
</p>

<p align="center">
  <a href="https://github.com/BluHExH/LocalVulnAI"><img src="https://img.shields.io/github/stars/BluHExH/LocalVulnAI?style=for-the-badge&logo=github" alt="Stars"/></a>
  <img src="https://img.shields.io/badge/version-0.6.0-blue?style=for-the-badge" alt="Version"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="MIT"/>
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python&logoColor=white" alt="Python"/>
</p>

> Authorized testing only. Scan only systems you own or have explicit permission to assess.

## Preview

<p align="center">
  <img src="docs/screenshots/scan-summary.svg" alt="CLI preview" width="720"/>
</p>

## Features

- Pattern-based source-code vulnerability checks with optional local Ollama analysis
- Web security-header checks, including optional browser-based page loading
- Authenticated web checks with custom headers and cookies
- Dockerfile, GitHub Actions workflow, dependency, and OpenAPI/Swagger heuristics
- HTML, Markdown, JSON, SARIF, and Burp-friendly reports
- Baselines, ignore rules, severity-based CI exit codes, and Slack/Discord webhooks

## Requirements

- Python 3.10+
- Optional: Ollama and a local model for AI-assisted analysis
- Optional deep web mode: Playwright Chromium browser

## Installation

Install from a source checkout:

```bash
git clone https://github.com/BluHExH/LocalVulnAI.git
cd LocalVulnAI
python -m venv .venv
# Activate the virtual environment, then:
python -m pip install --upgrade pip
python -m pip install -e .
```

For browser-based deep web checks, install the Playwright browser once:

```bash
python -m playwright install chromium
```

Alternatively, install development dependencies to run the test suite:

```bash
python -m pip install -e ".[dev]"
pytest -q
```

## Quick start

```bash
localvulnai init
localvulnai scan --path ./examples/sample_vulnerable_code --no-ai --fail-on high
localvulnai scan --path . --no-ai -o report.html -f html
```

You can also run it as a Python module: `python -m localvulnai`.

**Codespaces:** https://codespaces.new/BluHExH/LocalVulnAI

## Commands

```bash
localvulnai init
localvulnai scan --path ./src --no-ai --fail-on high
localvulnai scan --url https://example.com -H "Authorization: Bearer TOKEN" --cookie "session=abc"
localvulnai scan --url https://example.com --deep --no-ai
localvulnai scan --git-diff --no-ai
localvulnai baseline --path .
localvulnai scan --path . --no-ai -o out.sarif -f sarif
```

Use `--deep` to load the target page with Playwright before checking its main-document response headers. This does not crawl every link or perform intrusive testing.

## CI

GitHub Actions runs the test suite on Python 3.10, 3.11, and 3.12. The repository also includes a sample SARIF scanning workflow.

## Contributing and Security

- Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- Report vulnerabilities privately according to [SECURITY.md](SECURITY.md).
- Bug reports and feature requests can be opened using the repository issue templates.

## License

MIT. See [LICENSE](LICENSE).
