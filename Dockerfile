# Kintoun-Shomer: phishing and scam detector (command-line version)
FROM python:3.13-slim

# Run as a normal user, not root
RUN useradd --create-home --uid 10001 shomer
WORKDIR /app

COPY nimbusguard/ nimbusguard/
COPY main.py .

USER shomer
ENTRYPOINT ["python", "main.py"]
