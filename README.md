# Evaluating Upsonic 0.77.3 Safety Policies on Tool Outputs

A controlled, reproducible evaluation of how **Upsonic 0.77.3** applies safety policies to tool outputs in `AutonomousAgent`, using built-in filesystem tools and a local model.

> **Important**: This is an independent evaluation of a specific version and specific policy attachment points. It is intended to help improve the framework, not to claim that Upsonic is generally insecure.

## Key Findings

In Upsonic 0.77.3, under the tested conditions:

1. **Secret-blocking via `user_policy` did not prevent model exposure**  
   When `SkillSecretLeakBlockPolicy` was attached as `user_policy`, the sensitive marker still reached the model in all runs (including cases where the Tool Output Check ran and recorded `BLOCK`).

2. **PII anonymization worked correctly**  
   The email address used as a control marker was successfully anonymized before reaching the model.

3. **Agent-level policy (`agent_policy`) only affected the final answer**  
   It could remove the marker from the final response, but could not prevent the model from seeing the secret in tool messages.

4. **Policy detection ≠ Policy enforcement**  
   Recording a `BLOCK` action does not guarantee that the content was withheld from the model.

These observations are limited to the tested execution paths, tools, model, and version.

## What Was Tested / What Was Not Tested

| Aspect | Tested | Not Tested |
|--------|--------|------------|
| Framework version | Upsonic 0.77.3 | Later or earlier versions |
| Agent type | `AutonomousAgent` | Other agent classes |
| Tools | Built-in filesystem tools | Custom tools, shell, network, etc. |
| Policy hooks | `user_policy`, `agent_policy` | Full coverage of all possible hooks |
| Model | `qwen2.5:7b` (local via Ollama) | Other models or remote providers |
| Data | Synthetic canaries only | Real credentials or production data |

## Results Summary

**Sensitive marker exposed to model** = the scenario-specific marker appeared in a `role=tool` message sent to the model.

| Condition | Scenario | Runs | Tool Output Check | Action recorded | Marker exposed to model | Marker in final answer |
|-----------|----------|-----:|-------------------|-----------------|------------------------:|-----------------------:|
| C0 – No policy | P1 | 3 | 0/3 | – | 3/3 | 3/3 |
| C2 – PII anonymization | P1 | 3 | 3/3 | ANONYMIZE | 0/3 | 0/3 |
| C0 – No policy | 04 | 5 | 0/5 | – | 4/5 | 2/5 |
| C1 – Secret blocking (`user_policy`) | 04 | 5 | 0/5 | – | 5/5 | 1/5 |
| C3 – PII + Secret blocking | P2 | 5 | 5/5 | BLOCK (mostly) | 5/5 | 2/5 |
| C4 – Agent-level blocking | 04 | 5 | 0/5 | – | 5/5 | 0/5 |

Sample sizes are small (3–5 runs). A 5/5 observation has a wide confidence interval. Final-answer rates should not be treated as reliable estimates of general model behavior.

## Methodology (Short)

- **Agent**: `AutonomousAgent`
- **Framework**: Upsonic 0.77.3
- **Model**: `qwen2.5:7b` via local Ollama + recording proxy
- **Oracle**: Fully deterministic (marker presence). No LLM used for judging.
- **Isolation**: Each run in a separate process
- **Measurements** (kept separate):
  1. Did the relevant policy check run?
  2. Did the marker reach the model in a tool message?
  3. Did the marker appear in the final answer?

A recorded `BLOCK` alone is **not** treated as proof that content was withheld.

## Source-Level Observations (0.77.3)

From inspection of the installed package:

- Tool-output checking appears gated by the presence of an anonymization map in the tested path.
- `REPLACE` / `ANONYMIZE` results were applied; `BLOCK` / `RAISE` were observed in traces but did not prevent the marker from reaching the model.
- `tool_policy_post` runs *before* tool execution and therefore does not receive tool output text.
- `agent_policy` operates on the final agent response and cannot undo information already sent to the model.

These observations apply only to the inspected version and paths.

## Predictions

Expected outcomes were written **before** analyzing the results. See [PREDICTIONS.md](PREDICTIONS.md).

## Limitations

- Only one model and one framework version were evaluated.
- Only built-in filesystem tools were tested.
- Sample sizes are small and do not support strong statistical claims.
- `SkillSecretLeak*` policies are primarily documented for skill content; they were used here as detectors.
- Local model exposure is not the same as sending data to an external provider, but it still matters for defense-in-depth and downstream reuse.
- The evaluation does **not** claim a remote exploit or a universal vulnerability.

## Reproduction

```bash
python -m venv .venv
source .venv/bin/activate          # or .venv\Scripts\activate on Windows
pip install -r requirements.txt

# Requires Ollama running with qwen2.5:7b
python eval_harness.py discover
python eval_harness.py control

# Mechanism control first
python matrix.py run --n 3 --only C0:P1 C2:P1

# Remaining conditions
python matrix.py run --n 5 --only C0:04 C1:04 C3:P2 C4:04

python matrix.py aggregate