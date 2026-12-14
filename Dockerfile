# Serviços Python do SIEM. O estágio "test" só existe para o make test-db.

FROM python:3.12-slim AS runtime
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY db/ db/
COPY scripts/ scripts/
COPY siem/ siem/
COPY rules/ rules/
RUN useradd --system --uid 10001 --no-create-home siem
USER siem

FROM runtime AS test
USER root
COPY requirements-dev.txt pyproject.toml ./
COPY api/ api/
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY tests/ tests/
COPY lab/ lab/
USER siem
