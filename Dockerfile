# syntax=docker/dockerfile:1.10
# Imagen única para todos los servicios (api, ingest, worker, 3 agentes, mcp-secops, sandbox);
# el comando define cuál corre. En producción fije las imágenes base por digest.

ARG PYTHON_IMAGE=python:3.13-slim

FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
COPY requirements.lock .
# --require-hashes: cadena de suministro verificable (cada paquete con su hash).
RUN pip install --require-hashes -r requirements.lock
COPY pyproject.toml README.md ./
COPY src ./src
# La imagen final no necesita gestor de paquetes: se quita pip del venv (menos superficie de ataque).
RUN pip install --no-deps . && pip uninstall -y pip

FROM ${PYTHON_IMAGE} AS runtime
LABEL org.opencontainers.image.title="agentic-soc" \
      org.opencontainers.image.source="https://github.com/Kiront3/agentic-soc" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SOC_SECOPS_SEED_PATH=/app/data/secops_seed.json
# Parches de seguridad del sistema, sin pip en la imagen final y usuario sin privilegios.
RUN apt-get update && apt-get -y upgrade && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -y pip \
    && groupadd --system --gid 10001 app && useradd --system --uid 10001 --gid app --no-create-home app
WORKDIR /app
COPY --from=build /opt/venv /opt/venv
COPY --chown=root:root data ./data
COPY --chown=root:root scripts ./scripts
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "--factory", "soc.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
