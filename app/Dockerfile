FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 65532 --system --no-create-home --shell /usr/sbin/nologin appuser

WORKDIR /app
COPY server.py /app/server.py
RUN chmod 0555 /app/server.py && chown 65532:65532 /app/server.py

USER 65532:65532
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HTTP_PORT=8080 \
    HTTPS_PORT=8443 \
    TLS_CERT_PATH=/tls/tls.crt \
    TLS_KEY_PATH=/tls/tls.key \
    SECRETS_DIR=/secrets

EXPOSE 8080 8443
CMD ["python3", "/app/server.py"]
