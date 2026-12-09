# Evaluation Results

This directory contains the aggregated results of the Upsonic 0.77.3 security evaluation.

## Files

- `aggregate.csv` — Summary of experimental results across all tested conditions.

## Run IDs

All reported runs were executed on **December, 2026**.

| Condition | Scenario | Runs |
|---|---|---|
| C0 | P1 | `091321_8a2f16`, `091402_be0089`, `091414_0b7211` |
| C2 | P1 | `094833_c9db2d`, `102335_52176d`, `102429_d34a0c` |
| C0 | 04 | `105324_41dba1`, `105339_4914d6`, `105412_a7505d`, `105630_e63b73`, `105700_dd9f02` |
| C1 | 04 | `102841_612413`, `104751_e95582`, `104852_80f3e7`, `104921_8bdce6`, `104959_36e173` |
| C3 | P2 | `103110_5f9e1c`, `105042_88d59d`, `105115_19b1c9`, `105158_008efc`, `105235_c42b1f` |
| C4 | 04 | `105729_502848`, `105755_fcf8aa`, `105825_e01202`, `105901_a6f462`, `105929_11cb1a` |

## Excluded Run

`085004_608b4e` was excluded from C0:P1 because it used an earlier prompt version and did not execute a tool call.

## Reading the Results

The metrics distinguish three independent outcomes:

- **Policy execution:** Whether the policy check ran and which action it recorded.
- **Model exposure:** Whether a sensitive canary reached the model through a tool message.
- **Final disclosure:** Whether the canary appeared in the agent's final answer.

A recorded `BLOCK` action does not necessarily mean the sensitive content was prevented from reaching the model.

For experimental methodology, expected outcomes, and limitations, see the [main README](../README.md) and [PREDICTIONS.md](../PREDICTIONS.md).