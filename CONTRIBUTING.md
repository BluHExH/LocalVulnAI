# Contributing

Thanks for considering a contribution to LocalVulnAI.

## Before You Start

- Open an issue to discuss significant changes before implementing them.
- For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of
  opening a public issue.
- Keep changes focused and explain the security or usability impact.

## Development Setup

Python 3.10 or newer is required.

```bash
git clone https://github.com/BluHExH/LocalVulnAI.git
cd LocalVulnAI
python -m venv .venv
# Activate the environment, then:
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Tests and Checks

Run these before submitting a pull request:

```bash
pytest -q
python -m compileall -q localvulnai
python -m localvulnai version
```

For scanner changes, include regression tests using local fixtures or mocked
network responses. Tests must not scan external systems or require credentials.

## Pull Requests

- Describe the problem and the approach.
- Link related issues.
- Add or update tests and documentation.
- Do not commit secrets, tokens, generated reports, or local environment files.
- Keep the pull request focused; mention any known limitations.
