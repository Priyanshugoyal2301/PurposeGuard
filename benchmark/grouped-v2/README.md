# Synthetic group split v2

Manifest assembly begins with two input observations and can split read and
write across actors. Report workflows write an initial artifact before reading;
the review workflow also writes afterwards. These are deliberately distinct
synthetic shapes, not executions of independent real implementations.

The split registry assigns historical formatter and Iris/Wine/Abalone CSV trials
to development. The held-out IDs must match the corpus. The split checker
validates declared groups; it does not discover behavioral leakage. This
directory and the generator/comparators in the same freeze commit pin the
realized inputs. The oracle is used only after predictions. The two endpoints
can legitimately disagree: observed disallowed write and possible same-actor
read-to-write dependency are different claims. Exact byte influence is unscored.

Preflight: `python -B -m purposeguard.split_guard benchmark/grouped-v2/split.json`.
Run: `python -B -m purposeguard.grouped_benchmark --corpus grouped-v2`.
