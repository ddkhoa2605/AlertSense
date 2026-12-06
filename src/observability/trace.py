"""Explicit Langfuse spans for tool and LLM calls.

Inputs passed to these helpers must already be pseudonymized and safe to log.
The triage tool and LLM integrations log only query hashes and operational metadata,
not tool parameters, alert records, prompts, or responses.
"""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from time import perf_counter
from typing import Any

from src.config import get_settings

_UNSET = object()


class TraceRecorder:
    def __init__(
        self,
        observation: Any,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._observation = observation
        self._started_at = perf_counter()
        self._metadata = dict(metadata or {})

    def update(
        self,
        *,
        output: Any = _UNSET,
        usage: Mapping[str, int | float] | None = None,
        cost_usd: float | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        fields: dict[str, Any] = {}
        if output is not _UNSET:
            fields["output"] = output
        if usage is not None:
            fields["usage_details"] = dict(usage)
        if cost_usd is not None:
            fields["cost_details"] = {"total": cost_usd}
        if metadata is not None:
            self._metadata.update(metadata)
            fields["metadata"] = dict(self._metadata)
        if fields:
            self._observation.update(**fields)

    def record_error(self, error: Exception) -> None:
        error_name = type(error).__name__
        self._observation.update(
            level="ERROR",
            status_message=error_name,
            output={"error": error_name},
        )

    def record_latency(self) -> None:
        self._metadata["latency_ms"] = round(
            (perf_counter() - self._started_at) * 1000, 3
        )
        self._observation.update(
            metadata=dict(self._metadata)
        )


class _NoopObservation:
    """Stand-in when Langfuse is not configured: tracing is optional, the traced call still runs."""

    def update(self, **_fields: Any) -> None:
        return None


@contextmanager
def _noop_observation(**_fields: Any) -> Iterator[_NoopObservation]:
    yield _NoopObservation()


def _get_client() -> Any | None:
    """Langfuse client, or None when keys are missing (mock-first: no Langfuse server needed to run)."""
    settings = get_settings()
    secret = settings.langfuse_secret_key.get_secret_value()
    if not settings.langfuse_public_key or not secret:
        return None

    try:
        from langfuse import Langfuse
    except ImportError as exc:
        raise RuntimeError("Install the Langfuse SDK from requirements.txt.") from exc

    # The SDK keeps one exporter per public key, so repeated construction reuses it.
    return Langfuse(
        public_key=settings.langfuse_public_key,
        secret_key=secret,
        base_url=settings.langfuse_host,
    )


def flush() -> None:
    """Send buffered spans; call before a short-lived script (eval, CLI) exits."""
    client = _get_client()
    if client is not None:
        client.flush()


@contextmanager
def _trace(
    *,
    as_type: str,
    name: str,
    input: Any,
    model: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> Iterator[TraceRecorder]:
    client = _get_client()
    start = client.start_as_current_observation if client is not None else _noop_observation
    observation_args: dict[str, Any] = {
        "as_type": as_type,
        "name": name,
        "input": input,
    }
    if model is not None:
        observation_args["model"] = model
    if metadata is not None:
        observation_args["metadata"] = dict(metadata)

    with start(**observation_args) as observation:
        recorder = TraceRecorder(observation, metadata=metadata)
        try:
            yield recorder
        except Exception as exc:
            recorder.record_error(exc)
            raise
        finally:
            recorder.record_latency()


@contextmanager
def trace_tool(
    name: str,
    *,
    query: Mapping[str, Any],
    metadata: Mapping[str, Any] | None = None,
) -> Iterator[TraceRecorder]:
    """Record only a template id/query hash and safe outcome metadata, never query values or alert records."""
    with _trace(as_type="span", name=name, input=dict(query), metadata=metadata) as trace:
        yield trace


@contextmanager
def trace_llm(
    name: str,
    *,
    model: str,
    prompt: Any,
    metadata: Mapping[str, Any] | None = None,
) -> Iterator[TraceRecorder]:
    """Record only a redaction marker and safe usage metadata, never prompt or response content."""
    with _trace(
        as_type="generation",
        name=name,
        input=prompt,
        model=model,
        metadata=metadata,
    ) as trace:
        yield trace
