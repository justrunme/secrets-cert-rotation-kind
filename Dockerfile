FROM python:3.12-slim

RUN useradd --uid 65532 --system --no-create-home --shell /usr/sbin/nologin audit \
    && mkdir -p /tmp \
    && chown 65532:65532 /tmp

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .

USER 65532:65532
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

EXPOSE 9108
ENTRYPOINT ["k8s-secret-audit"]
