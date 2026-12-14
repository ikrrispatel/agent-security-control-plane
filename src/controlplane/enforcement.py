"""Pre-execution enforcement boundary for local tool providers."""

from __future__ import annotations

import json
import threading
import time
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from pathlib import Path
from typing import Any, Protocol

from .models import AuthorizationDecision, Decision, ExecutionResult, ToolRequest, canonical_json
from .policy import PolicyEngine
from .store import AuditStore


class ToolProvider(Protocol):
    def execute(self, request: ToolRequest) -> Any: ...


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
        self._executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="ascp-provider")

    def close(self) -> None:
        self._executor.shutdown(wait=True, cancel_futures=True)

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

        authorization = self.engine.authorize(request)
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
        if authorization.capability_id and not self.engine.consume_capability(
            authorization.capability_id, request
        ):
            return self._deny(
                request, "capability_race", "Capability became invalid before execution."
            )

        provider = self.providers.get(request.tool)
        if provider is None:
            return self._deny(
                request,
                "provider_unregistered",
                f"No provider is registered for tool {request.tool}.",
            )

        future = self._executor.submit(provider.execute, request)
        try:
            output = future.result(timeout=self.timeout_seconds)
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
        except FutureTimeoutError:
            future.cancel()
            decision = AuthorizationDecision(
                Decision.DENY,
                "provider_timeout",
                "The provider exceeded the enforcement timeout; its result was not returned.",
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
