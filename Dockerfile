FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

COPY config ./config
COPY data ./data

RUN useradd --system --uid 10001 triage
USER triage

ENTRYPOINT ["alert-triage"]
CMD ["eval"]
