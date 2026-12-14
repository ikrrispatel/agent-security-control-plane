# Security evaluation methodology

Run from the repository root:

```bash
PYTHONPATH=src python3 evaluations/run_evaluation.py
```

The harness is model-free and does not contact external systems. Expected
static-analysis labels live in `evaluations/manifest.json`, separate from the
scanner implementation. Development and a small public fixture holdout are
evaluated as rule-ID sets; the generated report records precision, recall,
false-positive, and false-negative counts by split and rule. The holdout is
reserved from development labels but is not private or representative of a
production corpus, so it is a regression split rather than independent
generalization evidence.

The adversarial cases exercise unauthorized requests, legitimate allowed
requests, replay, excessive/sensitive graph access, expired capabilities,
policy conflicts, untrusted tool responses, and modified audit records. A
case passes only when the observed control-plane outcome matches the labeled
security expectation. The harness does not inject expected results into the
policy engine.

The report separates authorization, replay, provider-boundary, capability,
graph, and audit-integrity case rates. A perfect score on the small public
fixture corpus is not a claim of complete static analysis or universal agent
security; the threat model and residual risks remain binding.

