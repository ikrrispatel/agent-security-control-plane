# Test evidence

The focused and complete Python suite passes:

```text
UV_CACHE_DIR=/tmp/projectforge-uv-cache uv run --locked pytest
36 passed
```

The suite covers typed model validation, scanner rules and malformed input,
graph explanations, policy precedence and capability lifecycle, concurrent
SQLite writes and audit tamper detection, replay/rate/timeout enforcement,
HTTP/MCP adapter contracts including transport identity binding, and CLI JSON
output. The held-out evaluation and benchmark harnesses are separate evidence
artifacts under `reports/`.

No coverage percentage is claimed because coverage measurement is not part of
this release's configured quality gate.
