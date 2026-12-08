FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[ml]"

COPY config ./config
COPY data ./data
COPY examples ./examples

# Train the ML model at build time so the image works offline out of the box.
RUN alert-triage train ml --samples 5000 --seed 42 > /dev/null

RUN useradd --system --uid 10001 triage && chown -R triage /app
USER triage

ENV TRIAGE_CLASSIFIER=ml TRIAGE_HOST=0.0.0.0 TRIAGE_PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"

ENTRYPOINT ["alert-triage"]
CMD ["serve"]
