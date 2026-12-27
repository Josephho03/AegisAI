# Build context: repository root (the image also needs the approved runbooks).
FROM python:3.12-slim
RUN pip install --no-cache-dir uv && useradd -u 10001 -m aegis
WORKDIR /srv/backend
ENV UV_COMPILE_BYTECODE=1 PYTHONUNBUFFERED=1 PATH=/srv/backend/.venv/bin:$PATH
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-dev --no-cache
COPY backend/ ./
COPY sensor/ /srv/sensor/
COPY knowledge/ /srv/knowledge/
RUN mkdir -p /srv/ml/artifacts /srv/ml/results && chown -R aegis /srv/ml
USER aegis
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
