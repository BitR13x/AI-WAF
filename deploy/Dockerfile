FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN groupadd --system aiwaf && useradd --system --gid aiwaf --home-dir /app aiwaf

COPY pyproject.toml ./
COPY src ./src
COPY config ./config
COPY rules ./rules
COPY page ./page

RUN pip install --no-cache-dir ".[onnx]" \
    && chown -R aiwaf:aiwaf /app

USER aiwaf

EXPOSE 9999

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9999/healthz', timeout=3)"

ENTRYPOINT ["ai-waf"]
CMD ["serve", "--config", "/app/config/waf.yaml", "--host", "0.0.0.0", "--port", "9999"]
