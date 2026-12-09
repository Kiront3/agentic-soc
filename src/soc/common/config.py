"""Configuración centralizada (12-factor). Todo se lee de variables de entorno con prefijo SOC_."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SOC_", env_file=".env", extra="ignore")

    environment: Literal["dev", "staging", "prod"] = "dev"
    service_name: str = "soc"
    log_level: str = "INFO"

    # --- LLM (Anthropic) -------------------------------------------------------------
    # "mock" = cerebro determinista para desarrollo y pruebas sin API key.
    # "anthropic" = modelo real vía SDK oficial (lee ANTHROPIC_API_KEY o `ant auth login`).
    llm_provider: Literal["anthropic", "mock"] = "mock"
    llm_model: str = "claude-opus-5-5"
    llm_effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    llm_max_tokens: int = 16000
    llm_timeout_s: float = 120.0
    # Si el clasificador de seguridad del modelo rechaza (contenido de ciberseguridad), la API
    # reintenta en otro modelo dentro de la misma llamada. Desactívelo si su plataforma no lo soporta.
    llm_server_fallbacks: bool = True

    # --- Langfuse (trazas de LLM) ------------------------------------------------------
    # Sin claves, el trazado queda desactivado (no-op) y nada sale de la red.
    langfuse_public_key: str | None = None
    langfuse_secret_key: SecretStr | None = None
    langfuse_base_url: str = "http://langfuse:3000"

    # --- Identidad de personas (JWT del IdP) ------------------------------------------
    jwt_secret: SecretStr = SecretStr("dev-only-change-me-dev-only-change-me")
    jwt_jwks_url: str | None = None
    jwt_issuer: str = "https://idp.example.local"
    jwt_audience: str = "soc-api"
    jwt_algorithms: list[str] = Field(default_factory=lambda: ["HS256"])

    # --- Identidad entre servicios ------------------------------------------------------
    # Formato "token:cliente:scope1,scope2;..." En prod: mTLS/SPIFFE o OAuth client-credentials.
    service_token: SecretStr = SecretStr("dev-worker-token")
    accepted_service_tokens: SecretStr = SecretStr(
        "dev-worker-token:worker:a2a:invoke;dev-agent-token:agents:secops:read,secops:contain,cases:write,sandbox:run"
    )
    agent_service_token: SecretStr = SecretStr("dev-agent-token")
    ingest_token: SecretStr = SecretStr("dev-ingest-token")

    # --- Agentes A2A --------------------------------------------------------------------
    triage_url: str = "http://triage:9101"
    investigation_url: str = "http://investigation:9102"
    containment_url: str = "http://containment:9103"
    public_base_url: str | None = None  # URL que anuncia la AgentCard (por defecto la interna)

    # --- Servidor MCP de operaciones de seguridad ----------------------------------------
    mcp_secops_url: str = "http://mcp-secops:8001/mcp"
    mcp_public_base_url: str = "http://localhost"
    mcp_allowed_hosts: list[str] = Field(
        default_factory=lambda: ["localhost:*", "127.0.0.1:*", "mcp-secops:*", "*.svc.cluster.local:*"]
    )
    secops_seed_path: str = "data/secops_seed.json"

    # --- Cola de alertas (NATS JetStream) -------------------------------------------------
    nats_url: str = "nats://nats:4222"
    nats_stream: str = "SOC_ALERTS"
    nats_subject_prefix: str = "soc.alerts"
    nats_dlq_subject: str = "soc.dlq.alerts"
    nats_consumer: str = "soc-ingest"
    nats_max_deliver: int = 5

    # --- Temporal (ejecución durable) ------------------------------------------------------
    temporal_address: str = "temporal:7233"
    temporal_namespace: str = "default"
    temporal_task_queue: str = "soc-incidents"
    approval_timeout_s: int = 4 * 3600

    # --- Políticas (OPA) ------------------------------------------------------------------
    policy_engine: Literal["opa", "local"] = "local"
    opa_url: str = "http://opa:8181/v1/data/soc/actions/decision"
    opa_timeout_s: float = 2.0
    disabled_agents: list[str] = Field(default_factory=list)
    protected_networks: list[str] = Field(
        default_factory=lambda: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]
    )
    max_block_hours: int = 168
    auto_block_max_hours: int = 24
    max_tool_calls_per_incident: int = 40

    # --- Sandbox de scripts de contención ----------------------------------------------------
    # "local": subproceso aislado en el mismo contenedor (dev/tests).
    # "remote": servicio sandbox dedicado, sin red de salida (compose/Kubernetes).
    sandbox_mode: Literal["local", "remote"] = "local"
    sandbox_url: str = "http://sandbox:9200"
    sandbox_timeout_s: float = 5.0
    sandbox_memory_mb: int = 128
    sandbox_max_script_chars: int = 6000
    sandbox_max_intents: int = 20

    # --- Límites de entrada ---------------------------------------------------------------
    max_alert_chars: int = 16000

    # --- Observabilidad (OpenTelemetry genérico) -------------------------------------------
    otel_exporter_otlp_endpoint: str | None = None

    @property
    def langfuse_enabled(self) -> bool:
        return bool(self.langfuse_public_key and self.langfuse_secret_key)


@lru_cache
def get_settings() -> Settings:
    return Settings()
