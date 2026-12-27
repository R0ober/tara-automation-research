# Dataset dev-ext: decisions

Date: 2026-12-26. Decided by the author before any patch was written. To be
carried out at stop I3.

## Why patches

The injector cannot generate the planned 30 L-tier defects per side. On the
dev scenarios, 200 seeds give 17 different C7 cases, all on the one step
AT-BRK-01-B3. I2 and I3 are one fixed template each, and both are already in
v1 dev.

## Decisions

1. New hand-written patches (I4, C8, U2, U3, U5) on the dev scenarios
   `TS-BRK-01`, `TS-BRK-04` and `TS-OTA-02`, in a new directory, through the
   injector's patch mechanism. The injector code does not change. The target
   is about 20 L-tier defects each in tune and holdout. The split is by defect
   theme, not by seed. A few generated C7 cases may go into tune, none into
   holdout.
2. Every patch carries its ground: exact quotes from the item definition or
   the functional specification, and why they make it a defect.
3. Patches are frozen once the author has checked them. A patch is never
   changed or dropped because a review model (Gemma, Qwen) does or does not
   find it, and the probe is not used to select patches.
4. No cross-check with two annotator models. After the author's check, Claude
   argues against each patch: why it might not be a defect. The author decides
   the disputed ones. All of it is recorded in the dev-ext description.
5. The author rewords about half of the holdout patches. The description marks
   which ones. **Changed by the author on 2026-12-27:** Claude rewords 13
   holdout patches instead. They carry `"_reworded_by": "claude-code"`, and
   `_reworded_by_author` stays `false` everywhere.
6. Limits to state: Claude, which is of another model family than the review
   models, drafted the patches; one person checked them; the dev scenarios
   have little structure (4 leaf steps, 4 requirements).

Decision 4 departs from ADR 0003, which cross-checks hand-written patches.
ADR 0005 will record this.
