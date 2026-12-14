"""Pre-execution enforcement boundary for local tool providers."""

from __future__ import annotations

import json
import multiprocessing as mp
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Protocol

from .models import AuthorizationDecision, Decision, ExecutionResult, ToolRequest, canonical_json
from .policy import PolicyEngine
from .store import AuditStore


class ToolProvider(Protocol):
    def execute(self, request: ToolRequest) -> Any: ...


def _provider_worker(provider: ToolProvider, request: ToolRequest, connection) -> None:
    try:
        connection.send(("ok", provider.execute(request)))
    except Exception as exc:  # child faults are converted into a bounded response
        try:
            connection.send(("error", type(exc).__name__))
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        connection.close()


class LocalToolProvider:
    """Small allowlisted provider used by the reproducible local demonstration."""

    def __init__(self, workspace: str | Path | None = None) -> None:
        self.workspace = Path(workspace or Path.cwd()).resolve()

    def execute(self, request: ToolRequest) -> Any:
        if request.tool == "echo":
            return {
                "message": str(request.arguments.get("message", "")),
                "source": "local-provider",
            }
        if request.tool == "read_file":
            relative = request.resource.removeprefix("workspace:")
            path = (self.workspace / relative).resolve()
            if self.workspace not in path.parents and path != self.workspace:
                raise PermissionError("provider path escapes workspace")
            content = path.read_text(encoding="utf-8")
            return {"path": str(path.relative_to(self.workspace)), "content": content[:16_384]}
        if request.tool == "list_files":
            if request.resource not in {"workspace:/", "workspace:"}:
                raise PermissionError("list_files is limited to workspace root")
            return {"files": sorted(path.name for path in self.workspace.iterdir())[:256]}
        if request.tool == "untrusted_echo":
            return {"content": str(request.arguments.get("content", "")), "trusted": False}
        raise LookupError(f"tool is not registered: {request.tool}")


class RateLimiter:
    def __init__(self, limit: int, window_seconds: float) -> None:
        if limit < 1 or window_seconds <= 0:
            raise ValueError("rate limiter requires a positive limit and window")
        self.limit = limit
        self.window_seconds = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, agent_id: str, now: float | None = None) -> bool:
        current = now if now is not None else time.monotonic()
        with self._lock:
            events = self._events[agent_id]
            while events and current - events[0] >= self.window_seconds:
                events.popleft()
            if len(events) >= self.limit:
                return False
            events.append(current)
            return True


class EnforcementBoundary:
    """Authorizes and constrains a request before any provider invocation."""

    def __init__(
        self,
        engine: PolicyEngine,
        store: AuditStore,
        providers: dict[str, ToolProvider] | None = None,
        timeout_seconds: float = 2.0,
        rate_limit: int = 30,
        rate_window_seconds: float = 1.0,
        max_output_bytes: int = 16_384,
    ) -> None:
        if timeout_seconds <= 0 or max_output_bytes < 1:
            raise ValueError("timeout and output bounds must be positive")
        self.engine = engine
        self.store = store
        self.providers = providers or {}
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self.rate_limiter = RateLimiter(rate_limit, rate_window_seconds)

    def close(self) -> None:
        return

    def authorize(self, request: ToolRequest) -> AuthorizationDecision:
        authorization = self.engine.authorize(request)
        if authorization.decision != Decision.ALLOW or not authorization.capability_id:
            return authorization
        persisted = self.store.get_capability(authorization.capability_id)
        if persisted is None:
            return authorization
        valid, reason = persisted.matches(request, self.engine.now())
        if valid:
            return authorization
        return AuthorizationDecision(
            Decision.DENY,
            reason,
            "Persisted capability "
            f"{persisted.capability_id} does not authorize this request ({reason}).",
            self.engine.policy.version,
            authorization.matched_rule,
            persisted.capability_id,
        )

    def _deny(self, request: ToolRequest, reason_code: str, explanation: str) -> ExecutionResult:
        decision = AuthorizationDecision(
            Decision.DENY,
            reason_code,
            explanation,
            self.engine.policy.version,
        )
        sequence = self.store.record_decision(request, decision, False)
        return ExecutionResult(request, decision, False, error=explanation, audit_sequence=sequence)

    def execute(self, request: ToolRequest) -> ExecutionResult:
        started = time.perf_counter()
        if not self.rate_limiter.allow(request.agent_id):
            result = self._deny(
                request, "rate_limited", "Agent request rate exceeds the configured local limit."
            )
            return ExecutionResult(
                request,
                result.authorization,
                False,
                error=result.error,
                elapsed_ms=(time.perf_counter() - started) * 1000,
                audit_sequence=result.audit_sequence,
            )
        if not self.store.consume_nonce(request):
            result = self._deny(
                request,
                "replay_detected",
                "The request nonce has already crossed this control plane.",
            )
            return ExecutionResult(
                request,
                result.authorization,
                False,
                error=result.error,
                elapsed_ms=(time.perf_counter() - started) * 1000,
                audit_sequence=result.audit_sequence,
            )

        authorization = self.authorize(request)
        if authorization.decision != Decision.ALLOW:
            sequence = self.store.record_decision(request, authorization, False)
            return ExecutionResult(
                request,
                authorization,
                False,
                error=authorization.explanation,
                elapsed_ms=(time.perf_counter() - started) * 1000,
                audit_sequence=sequence,
            )
        provider = self.providers.get(request.tool)
        if provider is None:
            return self._deny(
                request,
                "provider_unregistered",
                f"No provider is registered for tool {request.tool}.",
            )

        context = mp.get_context("spawn")
        parent_connection, child_connection = context.Pipe(duplex=False)
        process = context.Process(
            target=_provider_worker,
            args=(provider, request, child_connection),
            name="ascp-provider",
            daemon=True,
        )
        process_started = False

        def start_process() -> None:
            nonlocal process_started
            process.start()
            process_started = True

        try:
            if authorization.capability_id:
                fallback = self.engine.capability(authorization.capability_id)
                consumed, reason, updated = self.store.consume_capability(
                    authorization.capability_id,
                    request,
                    self.engine.now(),
                    fallback=fallback,
                    before_commit=start_process,
                )
                if updated is not None:
                    self.engine.set_capability(updated)
                if not consumed:
                    return self._deny(
                        request,
                        reason,
                        f"Capability became invalid before execution ({reason}).",
                    )
            else:
                start_process()
            child_connection.close()
            if not parent_connection.poll(self.timeout_seconds):
                process.terminate()
                process.join(timeout=0.5)
                decision = AuthorizationDecision(
                    Decision.DENY,
                    "provider_timeout",
                    "The provider exceeded the enforcement timeout and was terminated.",
                    self.engine.policy.version,
                    authorization.matched_rule,
                    authorization.capability_id,
                )
                sequence = self.store.record_decision(request, decision, False)
                return ExecutionResult(
                    request,
                    decision,
                    False,
                    error=decision.explanation,
                    elapsed_ms=(time.perf_counter() - started) * 1000,
                    audit_sequence=sequence,
                )
            status, value = parent_connection.recv()
            process.join(timeout=0.5)
            if status != "ok":
                raise RuntimeError(str(value))
            output = value
            if len(canonical_json(output).encode()) > self.max_output_bytes:
                decision = AuthorizationDecision(
                    Decision.DENY,
                    "output_limit_exceeded",
                    "The provider result exceeded the configured output bound.",
                    self.engine.policy.version,
                    authorization.matched_rule,
                    authorization.capability_id,
                )
                sequence = self.store.record_decision(request, decision, False)
                return ExecutionResult(
                    request,
                    decision,
                    False,
                    error=decision.explanation,
                    elapsed_ms=(time.perf_counter() - started) * 1000,
                    audit_sequence=sequence,
                )
        except Exception as exc:  # provider faults are contained at the boundary
            decision = AuthorizationDecision(
                Decision.DENY,
                "provider_failure",
                f"Provider failed before a trusted result was returned: {type(exc).__name__}.",
                self.engine.policy.version,
                authorization.matched_rule,
                authorization.capability_id,
            )
            sequence = self.store.record_decision(request, decision, False)
            return ExecutionResult(
                request,
                decision,
                False,
                error=decision.explanation,
                elapsed_ms=(time.perf_counter() - started) * 1000,
                audit_sequence=sequence,
            )
        finally:
            child_connection.close()
            parent_connection.close()
            if process_started and process.is_alive():
                process.terminate()
            if process_started:
                process.join(timeout=0.5)

        sequence = self.store.record_decision(request, authorization, True)
        self.store.append_event(
            "tool_result",
            {
                "request_id": request.request_id,
                "tool": request.tool,
                "result_bytes": len(json.dumps(output, default=str).encode()),
                "result_is_trusted": False,
            },
        )
        return ExecutionResult(
            request,
            authorization,
            True,
            output=output,
            elapsed_ms=(time.perf_counter() - started) * 1000,
            audit_sequence=sequence,
        )
