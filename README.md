# Kintoun-Shomer

Kintoun-Shomer (formerly Nimbus Guard) is a cybersecurity awareness and phishing/scam analysis tool, developed as part of a master's comprehensive project in cybersecurity.

It analyzes submitted text, emails and URLs with deterministic detection rules, with a machine-learning layer planned, and returns a risk verdict with the reasons behind it. It does not connect to submitted links.

## Current Status

- `input_parser.py`: safe input handling, input-type detection, validation and static URL parsing
- `detector.py`: rule engine; each finding reports matched text, rule, severity and reason
- `scorer.py`: severity-weighted scoring with low, moderate, high and critical risk tiers
- Next: Flask REST API, web front end and the machine-learning layer

## Run It

```
python main.py "URGENT: verify your account immediately at http://paypa1-secure.com/login"
```

Or with Docker, no Python install needed:

```
docker run --rm ghcr.io/solidsn3k/kintoun-shomer "paste a suspicious message here"
```

## CI/CD

A GitHub Actions pipeline (`.github/workflows/ci-cd.yml`) runs on every push:

- **CI:** installs pytest and runs the test suite in `tests/` (input validation, URL parsing, scoring tiers and end-to-end detection).
- **CD:** when the tests pass on `detector-rules`, it builds the Docker image (non-root, Python 3.13 slim) and publishes it to GitHub Container Registry.

Run the tests locally with `pip install -r requirements-dev.txt` and then `pytest`.

## AI Assistance Disclosure

AI tools (Claude and ChatGPT) were used during development for code review, explanations, debugging help and some starter code. All design decisions, testing and final code were reviewed and approved by the author.
