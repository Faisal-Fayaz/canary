# canary verdicts registry — container image.
#
# The service is small enough that a container is mostly a way to get a
# writable directory for the SQLite file and nothing else.

FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CANARY_REGISTRY_DB=/data/registry.db

WORKDIR /app

COPY pyproject.toml README.md ./
COPY app ./app

RUN pip install --no-cache-dir .

# The database lives on a volume, not in the image layer.
RUN mkdir -p /data
VOLUME ["/data"]

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
