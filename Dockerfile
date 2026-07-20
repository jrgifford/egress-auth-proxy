FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# ca-certificates: the proxy verifies real upstream (e.g. github.com) certs.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install .

# Run unprivileged; /certs holds the per-pod ephemeral MITM CA (a volume).
RUN useradd --create-home --uid 10001 eap \
    && mkdir -p /certs \
    && chown eap:eap /certs
USER eap

ENV EAP_CONFDIR=/certs \
    EAP_DATA_HOST=127.0.0.1 \
    EAP_DATA_PORT=8080 \
    EAP_CONTROL_HOST=0.0.0.0 \
    EAP_CONTROL_PORT=8081

EXPOSE 8080 8081
VOLUME ["/certs"]

ENTRYPOINT ["eap"]
