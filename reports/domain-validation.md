# Domain validation evidence

The model-free assessment in `reports/evaluation.json` covers development and a
small public fixture holdout plus unauthorized tool calls, legitimate
completion, replay, approval, policy conflict, sensitive graph access, expiry,
and audit manipulation. The holdout is not private or representative of
production generalization. The latest run reports:

- 11 true positives, 0 false positives, 0 false negatives;
- 1.0 pass rate for each recorded adversarial category;
- separate category counts for authorization, replay, provider boundary,
  capability, graph, and audit integrity;
- 1.0 legitimate-task completion for the single allowed case.

The benchmark in `reports/benchmarks.json` records the workload and host rather
than claiming a deployment SLO. It includes repeated scan timings,
authorization dispersion, concurrent enforcement, 500-event audit writes, and
hash-chain verification. The measurements are synthetic, single-process, and
host-specific; methodology and non-goals are in `docs/EVALUATION.md` and
`docs/BENCHMARKS.md`.
