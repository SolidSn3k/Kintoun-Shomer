# Kintoun-Shomer: phishing and scam detector (command line by default, web page optional)
FROM python:3.13-slim

# Run as a normal user, not root
RUN useradd --create-home --uid 10001 shomer
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY nimbusguard/ nimbusguard/
COPY static/ static/
# train_model.py is needed at run time: ml_model.py uses its scrub() clean-up
COPY main.py app.py train_model.py ./

# The trained models are not in Git, so they are not in this image: it runs rules only
# unless a models/ folder is mounted at /app/models (see README).

# Only matters for app.py: lets Docker's -p option reach the web page inside the container
ENV KS_HOST=0.0.0.0

USER shomer
ENTRYPOINT ["python", "main.py"]
