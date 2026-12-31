# Kintoun-Shomer

Kintoun-Shomer (formerly Nimbus Guard) is a cybersecurity awareness and phishing/scam analysis tool, developed as part of a master's comprehensive project in cybersecurity.

It analyzes submitted text, emails and URLs with deterministic detection rules plus a machine-learning score, and returns a risk verdict with the reasons behind it. It does not connect to submitted links.

## Current Status

Working today:

- `input_parser.py`: safe input handling, input-type detection, validation and static URL parsing
- `eml_reader.py`: decodes saved emails (base64, quoted-printable, HTML) so the rules see what the reader sees
- `detector.py`: rule engine; each finding reports matched text, rule, severity and reason
- `ml_model.py`: phishing score from two trained models (logistic regression and random forest), added to the verdict as one finding, NG-ML01
- `scorer.py`: severity-weighted scoring with low, moderate, high and critical risk tiers
- `threat_feed.py` and `top_sites.py`: local lists of known phishing hosts (OpenPhish) and popular sites (Tranco)
- `app.py` and `static/`: Flask API and web page that check pasted text and `.txt`, `.eml` and `.pdf` files

On the held-out test (920 emails, run once on December 24, 2026), the full tool caught 83.2% of phishing with a 1.1% false-alarm rate (F1 0.903). Details are in Entry 10 of the development log, `NimbusGuard_DevLog.docx`.

Next: the final report, and testing on a newer phishing set that includes AI-written emails.

## Set Up

Needs Python 3.13. On a Mac, from the project folder:

```
python3.13 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Two pieces are kept out of Git and are made on your own machine:

- **Trained models** (`models/`): `python train_model.py` trains them from the tuning split of the email dataset in `Sample emails/splits/`. Without them the tool still works, using the rules only, and says so with each result.
- **Known phishing hosts**: `python -m nimbusguard.threat_feed` downloads the current list.

## Run It

Web page, then open http://127.0.0.1:5000:

```
python app.py
```

Command line:

```
python main.py "URGENT: verify your account immediately at http://paypa1-secure.com/login"
```

## Run It with Docker

No Python install needed. Command line:

```
docker run --rm ghcr.io/solidsn3k/kintoun-shomer "paste a suspicious message here"
```

Web page, then open http://127.0.0.1:5000:

```
docker run --rm -p 127.0.0.1:5000:5000 --entrypoint python ghcr.io/solidsn3k/kintoun-shomer app.py
```

The published image has no trained models or known-phishing-host list, so it uses the rules only and catches less than the full tool. To add your own models, put `-v "$PWD/models:/app/models:ro"` after `--rm`. They should be trained with the same scikit-learn version as the image.

The published image is built for Intel/AMD processors. On an Apple silicon Mac, build your own with `docker build -t kintoun-shomer .` and use `kintoun-shomer` as the image name.

## CI/CD

A GitHub Actions pipeline (`.github/workflows/ci-cd.yml`) runs on every push:

- **CI:** installs pytest and runs the test suite in `tests/` (input validation, URL parsing, email decoding, scoring tiers, the API and end-to-end detection). The tests that need the trained models are skipped there. It also builds the Docker image and starts it, on the command line and as a web page.
- **CD:** when both pass on `detector-rules`, it builds the Docker image (non-root, Python 3.13 slim) and publishes it to GitHub Container Registry.

Run the tests locally with `pip install -r requirements-dev.txt` and then `pytest`.

## AI Assistance Disclosure

AI tools (Claude and ChatGPT) were used during development for code review, explanations, debugging help and some starter code. All design decisions, testing and final code were reviewed and approved by the author.
