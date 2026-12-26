# Focused probe: smoke run

Date: 2026-12-26. Design: [focused probe](2026-12-26-focused-probe-design.md).
Two jobs, one per Qwen model, 22 requests each, code `2891fbe`, image b12648,
one L40S each. The run answers technical questions; it does not rank models.

| Run | Slurm job | State | Elapsed | Load | GPU memory |
|---|---|---|---|---|---|
| `probe-qwen3.8-27b-smoke-1` | 332196 | COMPLETED | 28:05 | 10 s | 20.7 GB |
| `probe-qwen3.6-35b-a3b-smoke-1` | 332197 | COMPLETED | 6:35 | 11 s | 20.7 GB |

Image b12648 loads both architectures.

## Checks

Four positions per arm, with JSON schema.

| Model | Thinking | Sampling | Stopped at max_tokens | Repetition flags | Loops | Schema or thinking failures | Quotes not resolved | Budget stops |
|---|---|---|---|---|---|---|---|---|
| Qwen3.8-27B | off | greedy | 0 | 0 | 0 | 0 | 2 of 12 | - |
| Qwen3.8-27B | off | official | 0 | 0 | 0 | 0 | 2 of 10 | - |
| Qwen3.8-27B | on | greedy | 0 | 0 | 0 | 0 | 0 of 12 | 2 |
| Qwen3.8-27B | on | official | 0 | 0 | 0 | 0 | 0 of 7 | 1 |
| Qwen3.6-35B-A3B | off | greedy | 0 | 0 | 0 | 0 | 2 of 5 | - |
| Qwen3.6-35B-A3B | off | official | 0 | 0 | 0 | 0 | 3 of 7 | - |
| Qwen3.6-35B-A3B | on | greedy | 0 | 4 | 0 | 0 | 0 of 5 | 0 |
| Qwen3.6-35B-A3B | on | official | 0 | 4 | 0 | 0 | 1 of 4 | 0 |

- **Repetition.** Every flag is on the reasoning of Qwen3.6-35B-A3B (22% to
  33% repeated 8-word sequences). The four greedy texts were read in full: the
  model quotes the documents again and checks its finished answer several
  times, then stops by itself. None is a loop. Of the four official texts only
  the ends and the repeated lines were looked at; a loop there could not
  change the choice below.
- **Thinking with JSON schema.** Works for both models. The answers and the
  reasoning of the four requests without a schema equal those with it.
- **Quotes.** In three arms without thinking (both of Qwen3.8-27B and greedy
  of Qwen3.6-35B-A3B) the unresolved quotes are the same two correct values,
  `diagnostic_services[0].…` of COMP-EMBA. They fail because `evidence.py`
  does not resolve a list index in a field path. The unresolved quotes of the
  official arms of Qwen3.6-35B-A3B are errors of the model: with thinking off
  a wrong document, a shortened quote without an object ID, and a
  specification quote that is not verbatim; with thinking on a missing object
  ID.
- **Repeatability.** The repeated official requests gave identical text, with
  thinking off and on, for both models. This holds within one server process;
  it was not tested across jobs.

## Speed

| Model | Decode, median (range) | Time per request, thinking off | Time per request, thinking on |
|---|---|---|---|
| Qwen3.8-27B | 33 tokens/s (32 to 33) | 8 to 19 s | 76 to 159 s |
| Qwen3.6-35B-A3B | 130 tokens/s (121 to 147) | 2 to 7 s | 17 to 32 s |

## Sampling for the main run

By the rule fixed before the run (fewer failures in checks 1 to 3, greedy on a
tie): **greedy for all four Qwen arms**. Ties for Qwen3.8-27B (2 to 2, 0 to
0); greedy has fewer failures for Qwen3.6-35B-A3B (2 to 3, 0 to 1). The
differences are one quote each, so this is mostly the tie rule and no evidence
that greedy is better. The main run asks once per position, with JSON schema.

## Observations, not used for the choice

- Every arm reports both defects, but on c-8abcc3 (C8) both models give the
  wrong reason with thinking off: they say the requirement conflicts with
  the missing protection. With thinking on they give the label's reason, that
  the requirement does not serve the goal. The automatic score counts both.
- With thinking off, Qwen3.8-27B reports a finding on the clean CSR-BRK-04.2
  under both samplings, and Qwen3.6-35B-A3B on the clean AT-BRK-04-B1 under
  official sampling. With thinking on no control has a finding.
- Two of the four greedy thinking answers of Qwen3.8-27B reach the thinking
  budget of 4096 tokens. The answers are still valid. The budget stays as it is.
