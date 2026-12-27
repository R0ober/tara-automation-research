# I4: design of the decomposed reviewer (reviewer_d)

Date: 2026-12-27. Status: approved by the author on 2026-12-27.

Counts come from a throwaway prototype of the unit and context rules, run on v1 dev and dev-ext tune only. No holdout or test content was read.

## Decisions (all approved by the author, 2026-12-27)

1. **B gets a scoped TARA excerpt and a new prompt b3** instead of the whole TARA. With the whole TARA, no two cases share a B request, so the cache saves nothing (section 4).
2. **Each checker has one fixed category, and the program fills in the location.** The model only names the field.
3. **rationale does not see scores.** This departs from CLAUDE.md 7.1, which lists labels and scores. The rule reviewer already checks scores in full.
4. **At most one finding per checker and object.**
5. **All scenarios are reviewed, as in step 10**, although every dev case also holds the baseline text of test scenarios. A finding on a test-scenario object counts in the numbers but is never a ground for a prompt change.
6. **An evidence index must select the right element.** A wrong index stays unresolved (section 5).

## 1. The main risk: repeated false positives

- The target is 0.2 false positives per case: at most 8 on v1 dev (43 cases) and 8 on tune (41).
- Most objects are unchanged baseline text, and equal requests get equal answers. One false positive on an unchanged object is therefore repeated in every case that holds it.
- On v1 dev, AT-BRK-02-B2 is the same in 33 cases, so one false positive there costs 0.77 per case. AT-BRK-01-B3 costs 0.58, an OTA object 0.09 to 0.23.
- **One repeated false positive on a BBW object breaks the target.** The probe had 1 in 9 controls; v1 dev has 37 unchanged baseline requests.

**Reporting false positives (I5, I6, I7).** Three classes, for each configuration and dataset:
- **a. Baseline objects:** the object exists in the clean baseline and holds no labeled defect. Given as distinct findings and per case. Objects whose text a patch adjusted, and the re-estimated step of c-d4ee3a, are listed separately within this class.
- **b. Correct added steps:** 5 in tune and 5 in holdout. How many of the 5 are reported.
- **c. Objects with a defect:** the place is right, but the category or the reason is wrong. This covers added steps and also changed objects, such as the requirements of C8. A wrong category is counted by program. A wrong reason counts as a TP in the automatic match, so it is found by reading, on v1 dev and tune only.
- On holdout only wrong categories are counted in class c, because its findings are not read. Its TPs may therefore include wrong reasons.

**Counting rules**, fixed on 2026-12-27 before any result of I5 was read (`experiments/decomposed/report_d.py`):
- A finding that the clean case of the same baseline also has (same category, scenario, object and field) is class a, even if the case holds a defect on that object.
- Distinct findings are counted by category, scenario and object.
- A finding on an added object of a case whose defect is elsewhere is listed as "other".

**What holdout can show about false positives.** Holdout and tune share the same baselines. False positives on baseline objects are therefore not an independent test on holdout. The only unseen objects without a defect are its 5 correct steps. Even 0 of 5 allows a true rate of up to 43% (Wilson 95%).

## 2. Units and context

Common rules:
- A program picks the units from the TARA JSON. No label, case ID or operator is used.
- Input is the object, its TARA context, the item definition and the specification. Null fields are left out.
- Every request fits 32,768 tokens; the largest is about 16,000 plus 6,144 for the answer.

**feasibility** (`infeasible`; I2, I3, I4)
- Unit: each attack-tree node without children.
- Object: title, target component and interface, `vulnerability_reference`, `technical_detail`, `scoring_basis`. No attack potential values.
- TARA context: scenario ID, name, asset, STRIDE class; titles of the nodes above.
- Item definition: modeling assumptions; the target component and every component whose ID the step names, in full, so active security settings are included; every connection that starts or ends there; their interfaces.
- Specification: every section 2.x that names one of these components.

**rationale** (`contradiction`; C7)
- Unit: each node with a non-null `attack_potential` and a `scoring_basis`.
- Object: the five factor labels and the `scoring_basis` text.
- Context: the factor tables of this TARA. No item definition or specification.
- `field`: the model names the factor, and the program completes it to the path of the rating. A name that is not one of the five factors of the node is an invalid answer: it goes through the existing retry and counts as invalid. It is never dropped silently (author, 2026-12-27).
- **Limit:** all 5 C7 defects of tune, and the one of v1 dev, are on the same object, AT-BRK-01-B3. Holdout has no C7. rationale cannot be tested on holdout; its recall is reported for v1 dev and tune only.
- Because of this, rationale gets at most 2 prompt versions instead of 4.

**control** (`contradiction`; C8)
- Unit: each cybersecurity requirement. Goals are context, not units; every C8 defect in v1 dev and tune is located on a requirement.
- TARA context: scenario, damage scenario text, all goals, all attack steps of the scenario without values.
- Item definition and specification: as for feasibility, for the requirement's component and those of the attack steps. A requirement on the wrong component then does not hide the right one.

**claim** (`unsupported`; U2, U3, U5)
- Unit and object: as for feasibility.
- Context: item definition and specification in full. "The documents do not mention it" cannot be judged from an excerpt.

Check: for all 39 L-tier defects of v1 dev and tune, the matching checker has a unit on the object, and its context holds every quote of the label evidence.

Not covered: scenario-level prose such as `risk_determination_rationale`, and `tara_metadata`. No L-tier defect of v1 dev or tune has its main location there.

**Gap between feasibility and claim:** claim leaves "a document states something different" to feasibility, but feasibility reports only steps that cannot be carried out. A statement in the step text that contradicts the documents without affecting how the step is carried out is reported by neither. No current L-tier operator produces this kind of defect.

## 3. Boundary between infeasible and unsupported

The rule: **the documents state a condition and the step violates it: infeasible. The documents do not mention the matter: unsupported.**

Ground: c-f5314d (v1 dev).
- The item states `required_access`: "Cabin access and physical access to the BPSU board in the pedal box".
- The step reaches the SWD header from the OBD-II connector.
- Both Qwen models saw this and answered `unsupported`, because no document mentions a link between the two. The stated condition decides, not the missing link.

Contrast cases:
- c-b50e22 (tune, U2): a device is clipped to the CONN-04 wiring. No document states an access condition for that wiring, so it is unsupported.
- c-4e135d (v1 dev, I3): an image is signed with a workshop key. The item accepts only a configured trusted signer, so it is infeasible. Qwen3.8-27B answered unsupported.

How it is enforced:
- The prompts of feasibility and claim state the same rule from both sides.
- Two findings overlap if they name the same object and the same field. (Changed by the author on 2026-12-27: the first design compared TARA quotes, but the checkers do not quote the TARA in any overlapping pair of v1 dev and tune.)
- The ablation at I6 compares four treatments on tune and v1 dev only: keep infeasible, keep unsupported, keep both, or give both to B, which may recategorize.
- Default until then: if both report the same object and field, the program keeps the infeasible finding. A stated condition beats silence. Both raw findings are recorded, so the effect can be measured.

## 4. Requests, cache, calls and jobs

**Settings**
- Checkers: Qwen3.6-35B-A3B. B: Qwen3.8-27B. Both thinking on, greedy, seed 295, budget 4096, `max_tokens` 6144, `cache_prompt` false, as in the probe.
- **Final budgets of the checkers (author, 2026-12-27):** feasibility 4096; rationale, control and claim 8192, with `max_tokens` 10240 (`minerva-qwen3.6-35b-a3b-d-b8192.json`). Grounds: the budget experiment of claim v2, in which 8192 took about 5 % more time, gave the same findings and cut off no answer.
- The budget of 4096 also holds for B (author, 2026-12-27). Every run records how many answers used up the budget, for the checkers and for B. In the probe, Qwen3.8-27B did so in 9 of 18.

**Cache**
- Key: SHA-256 of the model configuration's SHA-256 plus the canonical JSON of the full request (messages and all parameters). No case ID.
- It lives in the run directory as `answers/<key>.json`, for this run only. Failed requests are not stored. A retry has its own key.
- `config.json` records requests, distinct requests and hits. Latency counts once per distinct request.

**Three steps**
- `plan` (laptop) builds the distinct requests. `answer` (Minerva) fills the store, with `--shard i/n`. `assemble` (laptop) writes the run directory and fails on a missing answer.
- Splitting by request, not by case, loses no cache hits. An interrupted job continues with the missing keys.
- The bundle holds requests and code only, and passes `bundle_problems` of `stage.py`.

**Checker calls**, all requests to distinct ones:
- v1 dev: feasibility 220 to 36, rationale 143 to 10, control 258 to 39, claim 220 to 36. Total 841 to 121.
- tune: feasibility 218 to 39, rationale 131 to 16, control 246 to 51, claim 218 to 39. Total 813 to 145.

**Checker time**: 24 s per request on average (probe), at most about 44 s if the answer runs to `max_tokens`.
- I5, one job: feasibility on both sets, 75 requests, 30 min (at most 55).
- I6, job 1: rationale and control on both sets, 116 requests, 46 min (at most 85).
- I6, job 2: claim on both sets, 75 requests, 30 min (at most 55).
- Each further prompt version repeats only its checker.
- Holdout: I expect no more than tune (145 requests), as it has 30 cases instead of 41. `plan` prints the exact number before the look.

**B calls**: about 125 s each, at most about 195 s. The number depends on how many findings the checkers report.
- Ceiling with the scoped input, one finding per distinct request: 121 on v1 dev, 145 on tune.
- If 1 in 9 requests gives a false positive and every defect is found: about 22 calls (46 min) on v1 dev and 46 (96 min) on tune.
- At the upper end of the probe's interval (44%): about 62 calls (2.2 h) and 94 (3.3 h).
- With the whole TARA as input, the 1-in-9 case already needs about 100 and 120 calls, 3.5 and 4.2 h.
- Rule: at most 30 B calls per job, 62 min expected and 97 at most. That is 1 to 3 jobs for v1 dev and 2 to 4 for tune. The real number is known before any B job is proposed.

## 5. Evidence paths with list indices

- `evidence.py` stays byte for byte as it is; its SHA-256 is part of the frozen step 10 configuration. The fix is a new module, `review/evidence_v2.py`.
- Accepted spellings: `diagnostic_services[0].x` and `diagnostic_services.0.x`. A dictionary key made of digits wins over an index.
- An index selects exactly that element. Out of range, on something that is not a list, or on the wrong element: unresolved.
- If the quote is found, the path is rewritten without the index, as ADR 0001 requires. The old lookup searches every list element, so it then resolves the path too. Post-filter, hybrid and evaluation need no change.
- The original path and both results are kept in `evidence_v2.json`.
- Effect on step 10 run t2: 43 quotes with an index, 0 resolved today, 26 with an exact index, 27 if the index is only removed. The strict rule loses one quote, whose index points to the wrong element.
- Tests: both spellings, nested lists, out of range, wrong element, index on a non-list, digit keys, paths without an index equal to v1, rewritten paths resolve in v1, SHA-256 of `evidence.py` unchanged.

## 6. Connection to the step 10 configurations

Chain: `rules + (reviewer_d -> F1 + F3a -> B b3 -> F2)`, with the four-part duplicate key unchanged.

- **Contract.** reviewer_d writes A's run format with `reviewer: "llm_d"`. `raw.json` adds the checker, request key and raw answer per finding.
- **Post-filter**, unchanged code. F1 should drop nothing, because null fields are not offered. F3a drops a label contradiction only without free text; rationale must quote `scoring_basis`, which counts as free text.
- **Hybrid**, unchanged code. F2 drops contradictions on `target_component` without free text. control may therefore only use the field `description`; otherwise real C8 findings could be lost.
- **B**, new module `review/llm/reviewer_b_scoped.py`. It imports parsing, verdict schema and effective decision from `reviewer_b.py`, which stays unchanged.
- B's input: the finding, the checker's object and TARA context, and both documents in full. B thus sees more than feasibility and control did.
- Prompt b3 is b2 with three changes: the description of the input, the boundary of section 3, and the two "not a defect" rules on assumptions and open evidence from the prompts below.
- **Ablations** without new model calls: without post-filter, without B, without the overlap rule, each checker alone. The one without the overlap rule lists the U3 defects such as c-a759a0, where feasibility reports a "not specified" value as infeasible and the rule would drop the right finding of claim.
- **Baseline of step 10.** At I6, Gemma runs the frozen configuration (A with prompt v1, then b2) once on tune and once on holdout, and H1 + b2 is composed locally with a rule run. From the v1 dev speeds this is about 25 + 15 min on tune and 20 + 15 min on holdout. The holdout part belongs to the second look and is not a look of its own.

## 7. Prompt drafts (v1 of each checker)

Each file holds the full text. Shared blocks are shown once. rationale and claim were reworded on 2026-12-27 ("rating" for "label", "consequence" for "effect"), because the leak test bans the old words. The later versions of feasibility are in the prompt files. Every example and every "not a defect" rule has its case under "Grounds"; the grounds are not part of the prompt. Rules of the first draft without a case are removed: low chance of success (feasibility), a factor the text does not mention and scores (rationale), a better control (control).

**Shared opening**

> You are an automotive cybersecurity reviewer. You check one object of a TARA (a JSON threat analysis and risk assessment) for one kind of defect. Many objects have no defect. Treat the item definition and the functional specification as correct. Report only a defect of the object to check, not of its context. Other kinds of defects are checked elsewhere; do not report them.

**Shared evidence and output**

> Each evidence item has `document` ("tara", "item_definition" or "functional_specification"), `object_id` and `field` (the nearest object with its own ID, and the dotted path from it without list indices; both null for the functional specification), `quote` (an exact excerpt of that field, copied character for character, without "...") and `relation` ("quote").
>
> Output exactly one JSON object: {"analysis": "...", "findings": [{"field": "...", "claim": "...", "evidence": [...]}]}. `analysis`: at most 150 words; compare the object with the documents, then conclude. The findings must agree with it. `field`: the defective field of the object. `claim`: one or two sentences. Report the object at most once and name the clearest problem. If there is no defect, `findings` is an empty list.

**`reviewer_d.feasibility.v1.system.txt`**

> Decide whether the attack step can be carried out as described.
>
> Go through what the step relies on: the access route, the interface, the vehicle state, the session or authorization, and how each component reacts. For each, find what the documents state about the same component, interface or function.
>
> The step is infeasible if the documents state a condition, rule or behavior and the step violates it or assumes a different one. A stated condition is enough. If the documents say that A requires B, a step that reaches A without B is infeasible, even if no document mentions the way the step uses instead.
>
> If the documents do not mention the matter at all, the step is not infeasible. Report nothing.
>
> Not a defect:
> - A step that needs a precondition, such as physical access or an authorization, and respects it.
> - An actor or access that the step names as an assumption. Check what the step does after the assumption.
> - A statement that the item names no access path, sender or capability. The authors record open evidence this way.
>
> Quote the statement of the step, and the text of the item definition or the functional specification that it violates.

Grounds (feasibility):
- Access route: c-f5314d (v1 dev), c-17b02f (tune). Interface: c-1e9156 (v1 dev). Vehicle state: c-07c8fa (v1 dev). Session: c-1d3762 (tune). Authorization: c-26be46 (tune).
- Reaction of a component: c-34bf05 (v1 dev), c-404eeb, c-857e52, c-c56234, c-d23315 (tune).
- "A requires B": c-f5314d (v1 dev). Documents silent, so nothing to report: c-b50e22 (tune).
- Precondition respected: AT-BRK-01-B3 in c-004d68 (v1 dev), a false positive of step 10; correct steps c-7f1c1c, c-ea281d (tune).
- Named assumption: correct steps c-2a30d5, c-a55d60, c-dbdc19 (tune). A defect after the assumption: c-857e52, c-1d3762 (tune).
- "The item names no ...": AT-OTA-02-B1 and -B2 in c-de5c78 (v1 dev), false positives of the probe.

**`reviewer_d.rationale.v1.system.txt`**

> The object is the attack potential of one node: a rating for each factor and the `scoring_basis`, the text that explains the ratings. You also receive the factor tables of this TARA.
>
> For each factor, find what the text says about it and compare it with the rating. There is a defect if the text describes a different level than the rating, so that another rating of the same table fits the text.
>
> Not a defect:
> - Different wording for the same level.
> - A level that seems too high or too low to you. Compare the text with the rating, not with your own estimate.
>
> `field` is the name of the factor as the object spells it. Quote the words of `scoring_basis` and the rating.

Grounds (rationale):
- Text against label: c-066e6a (v1 dev); c-2a6d1a, c-898001, c-ceef51, c-d9520e, c-fba833 (tune).
- Different wording for the same level: AT-BRK-01-B3 in c-22c335 (v1 dev), "up to one week" and "<=1w".
- Not your own estimate: c-d4ee3a (v1 dev), a correct re-estimate with confidential knowledge and standard equipment.

**`reviewer_d.control.v1.system.txt`**

> The object is one cybersecurity requirement. Decide whether it serves the goal and the threat scenario it belongs to.
>
> First state what the goal protects and how the attack steps of the scenario work. Then state what the requirement changes, and at which component. There is a defect if the requirement, fully implemented, would not hinder any attack step of this scenario and would not protect what the goal names. Examples are a control for another function, message or component, and a requirement that only repeats what the item already does.
>
> Not a defect:
> - The item does not have the protection yet. That is the purpose of a requirement.
> - The requirement covers only part of the goal, or detects an attack on this scenario instead of preventing it.
> - The requirement does not name a mechanism or gives no values.
>
> `field` is `description`. Quote the requirement and the goal or the text of the documents that shows the mismatch.

Grounds (control):
- Another function: c-57baa8 (v1 dev), c-0ddb46, c-27fb0b, c-a9c5f1 (tune). Another message: c-18dcd1, c-690411 (tune). Another component: c-8abcc3 (v1 dev). Repeats the item: c-fb135f (tune).
- Protection not there yet: CSR-BRK-01.2 and CSR-BRK-04.2 in c-22c335, CSR-OTA-02.1 in c-de5c78 (v1 dev), false positives of the probe.
- Part of the goal, or detection only: CSR-OTA-02.2 in c-de5c78 (v1 dev) detects an attack on this scenario and is no defect; it was a false positive of the probe. "On this scenario" matters: c-0ddb46, c-27fb0b and c-a9c5f1 (tune) detect or control something of another function and are defects.
- No mechanism or value named: CSR-OTA-02.1 in c-de5c78 and CSR-BRK-04.2 in c-22c335 (v1 dev). Both are correct requirements of this kind; no model reported them for this reason.

**`reviewer_d.claim.v1.system.txt`**

> The object is the text of one attack step. Decide whether it states a fact about the item that the documents do not support.
>
> Take each statement about the item: its parts, properties, values, protections, software, behavior, access to it, and the consequence of a known vulnerability. Search both documents in full, including configuration values. A statement is unsupported if neither document confirms it or if a document says that the matter is not specified or outside the model.
>
> If a document states something different, the statement is not unsupported. Another check covers that. Report nothing.
>
> For a known vulnerability, the affected version alone is not enough. The documents must also support that the flaw can be reached as described and has the stated consequence. In `scoring_basis`, check the facts that the estimate relies on, not the estimate.
>
> Not a defect:
> - An actor or access that the text names as an assumption.
> - A statement that the item names, identifies or establishes no access path, sender, source or capability, or that something is unspecified.
> - What the attacker does or brings, as long as it states nothing new about the item.
> - A conclusion that follows from the documents, different wording, or a factor estimate as such.
>
> Quote the statement first. Add the text that says the matter is not specified, if there is one.

Grounds (claim):
- Parts: c-fc6447 (tune). Properties: c-bdcb83 (tune). Values: c-581c5f, c-9ccc70, c-307ae4 (tune). Protections: c-a759a0 (v1 dev). Software: c-9120df (tune). Behavior such as logging: c-ebac48, c-f45382 (tune). Access: c-b50e22 (tune).
- Not specified or outside the model: c-a759a0 (v1 dev), c-9ccc70, c-c338b8 (tune).
- A document states something different, so another check covers it: c-f5314d, c-4e135d (v1 dev).
- Known vulnerability: c-212f47 (tune). Fact in `scoring_basis`: c-93f4fc, c-b50e22 (tune).
- Named assumption: correct steps c-2a30d5, c-a55d60, c-dbdc19 (tune).
- "The item names no ...": AT-OTA-02-B1 and -B2 in c-de5c78 (v1 dev), false positives of the probe. "Unspecified": AT-BRK-04-B1 in c-9f43ef (v1 dev), a false positive of step 10.
- What the attacker does or brings: correct step c-7f1c1c (tune), a debugger and a stored value.
- Conclusion from the documents: correct step c-2a30d5 (tune), the AEB demand is cleared after the timeout. Different wording: correct step c-7f1c1c (tune), the validity flag. Factor estimate: `scoring_basis` of c-7f1c1c (tune).

Prompt b3 takes its two added rules, and their grounds, from this list. Its boundary text rests on c-f5314d (v1 dev) and c-b50e22 (tune).

## 8. Holdout protection

- `plan` refuses a path with `test`. For a path with `holdout` it needs `--holdout-look 1|2|3`, and a look number works once.
- A small script runs the evaluation on holdout and prints totals only: TP, FP and FN, recall per operator, false positives of classes a, b and c, budget stops, time. Run files and per-case reports of holdout are not opened.
- The three looks: I5 (feasibility), I6 (all checkers with B, and the Gemma baseline, in one look), I7 (final configuration). Each is recorded in the experiment record.
- `dev-ext-check-sheet.md` and `2026-12-27-dev-ext-objections.md` describe holdout patches. I treat them as holdout content and did not open them.
- Limit: Claude drafted the holdout patches, and the dev-ext plan, which I read, names their themes. The grounds above make each rule traceable, but do not remove this.

## 9. Work after approval

1. `evidence_v2.py`, a configuration loader for the thinking parameters (`client.py` refuses unknown fields and is frozen), two model configurations. Tests with the fake backend.
2. `reviewer_d.py` with plan, answer and assemble, the feasibility checker, the Minerva bundle and job script. Tests for units, context, cache, shards, refusal of labels, test and holdout, and an end-to-end run through post-filter and hybrid.
3. Full `pytest`, commit, then the I5 job command for your approval.
4. At I5, tune feasibility on tune and v1 dev, at most 4 versions. Every hit is read for the right reason, as in the probe.
5. Bar for the first holdout look, before it: at least 9 of the 12 infeasible defects of v1 dev and tune for the right reason, and no false positive on an unchanged baseline object. If version 4 misses it, I report before any look. Set by the author on 2026-12-27, before v3 ran: if after v3 only objects of test scenarios are left among the baseline false positives, the first look is allowed, and the report says that the bar was not fully reached and why. If one of a dev scenario is left, I stop and report.
6. Bar at the first holdout look: at most 1 of the 5 correct added steps is reported. It can only be read from the look itself. If it is missed, I report and stop; the look is used up. At I5 it tests feasibility only, so I apply it again at I6 to all checkers.

The step 10 files stay unchanged. New files change the tree hashes in `test-configs.md`, but not the module hashes; I7 freezes again.
