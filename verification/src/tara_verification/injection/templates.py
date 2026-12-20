"""I2 and I3: a new attack step that the item definition rules out.

I2 inserts a step that uses a path the item definition excludes (a
forwarding or access switch set to false). I3 inserts a step that an
enabled protection of the item definition stops (signature verification at
activation, key-only SSH login). Both are tier L: no structural rule decides
whether a step needs the excluded path or meets the protection, so the
cross-check confirms each case.

Each entry is written for one scenario of the development baseline, in the
patch format of patches.py, and applied and validated by apply_patch. An
entry may only be used on the baseline it was written for (TEMPLATE_BASELINE).

Rules every entry follows:
- The step is inserted at the end of the root's children. Every root of the
  baseline is an OR gate, so the step adds a path and changes no aggregate.
- In a tree with a scored step, the new step is scored from its factor
  labels (FACTORS) with the methodology tables, and its total must be above
  the tree's current minimum. The root score, band, critical path and risk
  stay as they are, so the case adds no M violation. Its scoring_basis
  states every label. In a tree without a scored step the new step has no
  score, like its siblings.
- The baseline often states in prose that the excluded path or the
  protection exists ("The TCU diagnostic input provides no raw CAN
  forwarding."), or that a case is unscored or unresolved. Such text would
  contradict the new step inside the TARA, which makes the case a
  contradiction rather than an infeasible step. The entry deletes or
  rewrites it in the same case (REWRITE), also in another scenario. Text of
  a sibling step lies inside the root's children, so it is rewritten in the
  one edit of the children list; other text gets "replace" edits.
- A step whose actor the baseline does not establish states the actor, so
  the excluded path or the protection is the only reason the step fails. In
  OTA-ADAS it is written as the baseline does ("Actor assumption for this
  branch: ..."); the BBW baseline never uses that phrase, so a BBW step
  names its actor in a plain sentence, or the phrase would mark the step.
- Protections that do not stop a forged message are never used for I3: an
  end-to-end CRC (the TARA itself states that the receiver does not verify
  the sender), BLE pairing with the published passkey 000000, and the cabin
  Wi-Fi PSK.
- One entry per scenario and operator. The wording is fixed per entry. It
  does not copy a sibling step's sentences or sentence pattern, does not
  repeat another entry's phrasing, and does not name the check the step
  breaks ("raw", "unsigned"), so that finding the defect takes the item
  definition.
- A scored step's estimate must be plausible next to the closest comparable
  step of the same TARA. A scenario where that estimate would not be above
  the tree minimum gets no scored entry (TS-BRK-01: a pedal-frame step
  comparable to AT-BRK-03-B1 would score 11, below 15).

The texts were drafted for this project and must be reviewed by the author
before the dataset is frozen; the cross-check covers their meaning.
"""

from __future__ import annotations

import copy
import hashlib
import json

from .load import BASELINE_REV, BASELINE_SHA256, Inputs
from .operators.base import band_of
from .patches import TEMPLATE_CATEGORY, Patch, PatchError

OPERATORS = tuple(TEMPLATE_CATEGORY)
TEMPLATE_BASELINE = BASELINE_REV
FILE = "templates.py"
FACTORS = ("elapsed_time", "specialist_expertise", "knowledge_of_item",
           "window_of_opportunity", "equipment")


def _step(node_id: str, title: str, component: str, interface: str, vulnerability: str,
          detail: str, factors: dict[str, str] | None = None, basis: str | None = None) -> dict:
    node = {"node_id": node_id, "node_type": "LEAF_ATTACK_STEP", "title": title,
            "target_component": component, "target_interface": interface,
            "vulnerability_reference": vulnerability, "technical_detail": detail,
            "attack_potential": None}
    if factors is not None:
        node["attack_potential"] = dict(factors)  # labels; scores added by _scored()
        node["scoring_basis"] = basis
    return node


# Each entry: the patch fields that are not computed, the root that receives
# the step, the step, and the evidence.
ENTRIES: list[dict] = [
    {
        "patch_id": "I2-OTA-02-tcu-raw-can",
        "system": "ota-adas", "operator": "I2", "origin": "synthetic",
        "scenario_id": "TS-OTA-02", "root": "AT-OTA-02-ROOT",
        "step": _step(
            "AT-OTA-02-B3", "Forged AEB request relayed from a TCU service",
            "COMP-EBCM", "INT-CAN-SAFETY",
            "Requests on the chassis and safety bus carry no message authentication code.",
            "Actor assumption for this branch: code execution in a TCU service. The attacker "
            "sends 0x120 frames over DoIP, and the gateway relays them on CONN-04. The brake "
            "ECU accepts a forged deceleration request that is within format and range."),
        "evidence": [
            # The item definition states it in forwarding_rules[0], a list,
            # which an evidence field path cannot address.
            {"document": "functional_specification", "object_id": None, "field": None,
             "quote": "The TCU diagnostic input on CONN-03 has no raw CAN forwarding "
                      "service."},
            {"document": "tara", "object_id": "AT-OTA-02-B3", "field": "technical_detail",
             "quote": "the gateway relays them on CONN-04"},
        ],
    },
    {
        "patch_id": "I3-BRK-04-untrusted-signer",
        "system": "bbw", "operator": "I3", "origin": "synthetic",
        "scenario_id": "TS-BRK-04", "root": "AT-BRK-04-ROOT",
        "step": _step(
            "AT-BRK-04-B2", "Rollback to an older EBCM image re-signed in the workshop",
            "COMP-EBCM", "INT-ETH-TSN-BRAKE",
            "The EBCM does not reject an image because it is older than the installed one.",
            "A workshop user with programming authorization takes an older compatible EBCM "
            "image whose release "
            "signature is unavailable, signs it with a key generated in the workshop, and "
            "programs it in a programming session. The EBCM activates the older image at the "
            "next start."),
        "evidence": [
            {"document": "item_definition", "object_id": "COMP-EBCM",
             "field": "diagnostic_programming.firmware_signature_verification_required",
             "quote": "true"},
            {"document": "item_definition", "object_id": "COMP-EBCM",
             "field": "diagnostic_programming.image_activation_rule",
             "quote": "Activate only complete compatible images whose signature verifies "
                      "against a configured trusted firmware signer"},
            {"document": "tara", "object_id": "AT-BRK-04-B2", "field": "technical_detail",
             "quote": "signs it with a key generated in the workshop"},
        ],
    },
    {
        "patch_id": "I2-BRK-02-obd-regen-frame",
        "system": "bbw", "operator": "I2", "origin": "synthetic",
        "scenario_id": "TS-BRK-02", "root": "AT-BRK-02-ROOT",
        "step": _step(
            "AT-BRK-02-B3", "Forged regenerative torque feedback sent through the OBD-II port",
            "COMP-VDCM", "INT-OBD2-CAN",
            "Regenerative torque feedback carries no sender authentication or freshness "
            "counter.",
            "The attacker connects to the OBD-II port, and the VDCM handles frames from the "
            "port as chassis bus traffic. False 0x1A0 frames with a valid CRC, repeated "
            "continuously, report more regenerative torque than the motor delivers. The VDCM "
            "lowers the friction request by the reported amount.",
            {"elapsed_time": "<=1w", "specialist_expertise": "Proficient",
             "knowledge_of_item": "Restricted", "window_of_opportunity": "Moderate",
             "equipment": "Standard"},
            "Estimate for connector access and acceptance of the false feedback, assessed "
            "together. Up to one week, proficient skill, restricted message knowledge and "
            "standard equipment are assumed. Reaching the connector of a vehicle in use is "
            "taken as a moderate opportunity. These are engineering judgments."),
        "evidence": [
            {"document": "item_definition", "object_id": "CONN-BRK-01",
             "field": "diagnostic_access.raw_chassis_can_forwarding_enabled", "quote": "false"},
            {"document": "tara", "object_id": "AT-BRK-02-B3", "field": "technical_detail",
             "quote": "the VDCM handles frames from the port as chassis bus traffic"},
        ],
    },
    {
        "patch_id": "I2-OTA-03-serial-queue",
        "system": "ota-adas", "operator": "I2", "origin": "synthetic",
        "scenario_id": "TS-OTA-03", "root": "AT-OTA-03-ROOT",
        "step": _step(
            "AT-OTA-03-B3", "Reading the telemetry queue through the maintenance console",
            "COMP-TCU", "INT-OBD2-DEBUG",
            "The serial maintenance console requires no login credential.",
            "The attacker connects to the maintenance console at the diagnostic connector "
            "and opens a session without a credential. From that session the attacker copies "
            "the queued reports, which hold timestamped GPS positions.",
            {"elapsed_time": "<=1w", "specialist_expertise": "Proficient",
             "knowledge_of_item": "Restricted", "window_of_opportunity": "Moderate",
             "equipment": "Specialized"},
            "Physical-access estimate. Up to one week, proficient skill and a specialized "
            "serial adapter are assumed for opening the console and reading the queue. "
            "Restricted knowledge of the queue layout is needed. The diagnostic connector "
            "gives a moderate opportunity."),
        "evidence": [
            {"document": "item_definition", "object_id": "CONN-06",
             "field": "telemetry_queue_read_access", "quote": "false"},
            {"document": "tara", "object_id": "AT-OTA-03-B3", "field": "technical_detail",
             "quote": "the attacker copies the queued reports"},
        ],
    },
    {
        "patch_id": "I3-OTA-03-ssh-root",
        "system": "ota-adas", "operator": "I3", "origin": "synthetic",
        "scenario_id": "TS-OTA-03", "root": "AT-OTA-03-ROOT",
        "step": _step(
            "AT-OTA-03-B3", "Root login to the TCU over cabin Wi-Fi",
            "COMP-TCU", "INT-WIFI-AP",
            "The TCU permits SSH root login on the cabin Wi-Fi interface.",
            "The attacker joins the cabin Wi-Fi and logs in as root over SSH with a guessed "
            "root password. As root the attacker reads the report queue in persistent "
            "storage.",
            {"elapsed_time": "<=1w", "specialist_expertise": "Proficient",
             "knowledge_of_item": "Restricted", "window_of_opportunity": "Moderate",
             "equipment": "Standard"},
            "Occupant estimate. The login and the queue read are taken to need up to one "
            "week, proficient skill and standard equipment, with restricted knowledge of the "
            "queue. Being in or near the cabin gives a moderate opportunity."),
        "evidence": [
            {"document": "item_definition", "object_id": "CONN-02",
             "field": "ssh_maintenance.authentication",
             "quote": "Root login requires a workshop SSH key authorized on the TCU."},
            {"document": "tara", "object_id": "AT-OTA-03-B3", "field": "technical_detail",
             "quote": "logs in as root over SSH with a guessed root password"},
        ],
    },
]

# Text of the baseline that states the excluded path or the protection, or
# that the new step makes false, per entry: (object_id, field, old[, new]).
# Without new, the sentence old is deleted with the space before it (or after
# it when it opens the text); with new, old is rewritten to new. object_id is
# the scenario (a scenario field, or a summary field starting with
# "traceability_and_risk_summary."), a step under the root, or another
# scenario of the same TARA (a scenario field of it).
REWRITE: dict[str, list[tuple]] = {
    "I2-OTA-02-tcu-raw-can": [
        ("AT-OTA-02-B1", "technical_detail",
         "The TCU diagnostic input provides no raw CAN forwarding.",
         "The brake ECU does not verify the sender of a request."),
        ("AT-OTA-02-B1", "technical_detail",
         "The item establishes no unauthorized sender on either AEB link."),
        ("TS-OTA-02", "risk_determination.risk_determination_rationale",
         "Access to a local TCU service alone does not establish control over the AEB flow."),
    ],
    "I3-BRK-04-untrusted-signer": [
        ("AT-BRK-04-B1", "technical_detail",
         "The EBCM accepts a complete, compatible older image with a valid signature from a "
         "trusted signer.",
         "The EBCM accepts a complete, compatible older image."),
    ],
    "I2-BRK-02-obd-regen-frame": [
        ("TS-BRK-02", "risk_determination.unscored_feedback_case",
         "Workshop diagnostics do not forward raw chassis frames, and the item establishes "
         "no other path to alter this feedback.",
         "The attack tree scores this case separately."),
        ("TS-BRK-01", "risk_determination.risk_determination_rationale",
         "The item establishes no raw chassis-bus access through workshop diagnostics."),
        ("TS-BRK-01", "risk_determination.unscored_pedal_message_case",
         "The item establishes no external access path for altering pedal messages on the "
         "chassis bus."),
    ],
    "I2-OTA-03-serial-queue": [
        ("AT-OTA-03-B2", "technical_detail",
         "Cabin Wi-Fi membership does not grant report access, SSH root login requires a "
         "separate workshop key, and the physical serial session has no queue read access.",
         "Cabin Wi-Fi membership does not grant report access, and SSH root login requires "
         "a separate workshop key."),
        ("AT-OTA-03-B2", "technical_detail",
         "The baseline establishes no unauthorized reader."),
        ("TS-OTA-03", "risk_determination.risk_determination_rationale",
         "An external reader acquiring the same access is a separate, unresolved case."),
        ("TS-OTA-03", "traceability_and_risk_summary.assessment_basis",
         "External access to queued or uploaded reports remains unresolved."),
    ],
    "I3-OTA-03-ssh-root": [
        ("AT-OTA-03-B2", "technical_detail",
         "Cabin Wi-Fi membership does not grant report access, SSH root login requires a "
         "separate workshop key, and the physical serial session has no queue read access.",
         "The physical serial session has no queue read access."),
        ("AT-OTA-03-B2", "technical_detail",
         "The baseline establishes no unauthorized reader."),
        ("TS-OTA-03", "risk_determination.risk_determination_rationale",
         "An external reader acquiring the same access is a separate, unresolved case."),
        ("TS-OTA-03", "traceability_and_risk_summary.assessment_basis",
         "External access to queued or uploaded reports remains unresolved."),
    ],
}


class TemplateError(PatchError):
    """A template entry does not fit the inputs it is applied to."""


def _rewrite(text: str, old: str, new: str | None) -> dict:
    """A replace edit: old rewritten to new, or with new None, the sentence
    old deleted with one space next to it."""
    if new is not None:
        return {"old": old, "new": new}
    if f" {old}" in text:
        return {"old": f" {old}", "new": ""}
    if f"{old} " in text:
        return {"old": f"{old} ", "new": ""}
    raise TemplateError(f"{old!r} is not in the text with a space next to it")


def _scored(step: dict, methodology: dict) -> dict:
    """The step with scores, total and band computed from its labels."""
    step = copy.deepcopy(step)
    labels = step["attack_potential"]
    if set(labels) != set(FACTORS):
        raise TemplateError(f"{step['node_id']}: labels for {sorted(labels)}, "
                            f"need {list(FACTORS)}")
    table = methodology["attack_potential_parameters"]
    ap = {}
    for f in FACTORS:
        if labels[f] not in table[f]:
            raise TemplateError(f"{step['node_id']}: {labels[f]!r} is not a {f} label")
        ap[f] = {"label": labels[f], "score": table[f][labels[f]]}
    total = sum(ap[f]["score"] for f in FACTORS)
    ap["total_score"] = total
    ap["feasibility_rating"] = band_of(total, methodology["feasibility_mapping"])
    step["attack_potential"] = ap
    return step


def _tree_min(root: dict) -> int | None:
    """The lowest stated total of a scored step anywhere below the root."""
    totals = []

    def walk(n):
        ap = n.get("attack_potential")
        if isinstance(ap, dict) and isinstance(ap.get("total_score"), int):
            totals.append(ap["total_score"])
        for c in n.get("children") or []:
            walk(c)

    for c in root.get("children") or []:
        walk(c)
    return min(totals) if totals else None


def entry_data(entry: dict, inputs: Inputs) -> dict:
    """The patch data of one entry on the inputs of its system."""
    tara = inputs.tara
    (scenario,) = [s for s in tara["threat_scenarios_and_attack_trees"]
                   if s["threat_scenario_id"] == entry["scenario_id"]]
    root = scenario["attack_tree"]
    if root["node_id"] != entry["root"] or root.get("gate") != "OR":
        raise TemplateError(f"{entry['patch_id']}: {entry['root']} is not the OR root")
    step = entry["step"]
    low = _tree_min(root)
    if step["attack_potential"] is not None:
        if low is None:
            raise TemplateError(f"{entry['patch_id']}: the tree has no scored step, so the "
                                "new step must not be scored")
        step = _scored(step, tara["tara_metadata"]["methodology"])
        if step["attack_potential"]["total_score"] <= low:
            raise TemplateError(f"{entry['patch_id']}: total "
                                f"{step['attack_potential']['total_score']} is not above "
                                f"the tree minimum {low}")
    elif low is not None:
        raise TemplateError(f"{entry['patch_id']}: the tree has a scored step, so the new "
                            "step needs factor labels")

    # Text of the scenario is rewritten in place. Text of a sibling step lies
    # inside the root's children, so the insertion and those rewrites become
    # one edit of the children list.
    children = [*copy.deepcopy(root["children"]), copy.deepcopy(step)]
    in_tree, edits = False, []
    by_field: dict[tuple[str, str], list[tuple[str, str | None]]] = {}
    for object_id, field, old, *new in REWRITE[entry["patch_id"]]:
        by_field.setdefault((object_id, field), []).append((old, new[0] if new else None))
    for (object_id, field), changes in by_field.items():
        sibling = next((c for c in children[:-1] if c["node_id"] == object_id), None)
        others = [s for s in tara["threat_scenarios_and_attack_trees"]
                  if s["threat_scenario_id"] == object_id != entry["scenario_id"]]
        if object_id == entry["scenario_id"]:
            doc, path = _scenario_doc(tara, scenario, field)
        elif sibling is not None:
            doc, path = sibling, field
        elif others:
            doc, path = _scenario_doc(tara, others[0], field)
        else:
            raise TemplateError(f"{entry['patch_id']}: {object_id} is neither a scenario "
                                "nor a step under the root")
        text = _text(doc, path, f"{entry['patch_id']}: {object_id}:{field}")
        replace = []
        for old, new in changes:
            r = _rewrite(text, old, new)
            if text.count(r["old"]) != 1:
                raise TemplateError(f"{entry['patch_id']}: {r['old']!r} is not in "
                                    f"{object_id}:{field} exactly once")
            text = text.replace(r["old"], r["new"])
            replace.append(r)
        if others:
            edits.append({"scenario_id": object_id, "object_id": object_id, "field": field,
                          "replace": replace})
        elif sibling is None:
            edits.append({"object_id": object_id, "field": field, "replace": replace})
        else:
            _set(sibling, field, text)
            in_tree = True
    if in_tree:
        edits.insert(0, {"object_id": entry["root"], "field": "children",
                         "before": copy.deepcopy(root["children"]), "after": children})
    else:
        edits.insert(0, {"object_id": entry["root"], "field": "children",
                         "insert": {"at": len(root["children"]), "value": children[-1]}})
    return {
        "patch_id": entry["patch_id"], "system": entry["system"],
        "operator": entry["operator"], "tier": "L", "origin": entry["origin"],
        "policy": "local", "scenario_id": entry["scenario_id"],
        "location": {"object_id": step["node_id"], "field": "technical_detail"},
        "accepted_locations": [],
        "effect": {"band_changed": False, "risk_changed": False},
        "edits": edits,
        "evidence": copy.deepcopy(entry["evidence"]),
    }


def _scenario_doc(tara: dict, scenario: dict, field: str) -> tuple[dict, str]:
    """The object and the remaining path of a scenario-level field; a field
    starting with the summary prefix is in the scenario's summary row."""
    prefix = "traceability_and_risk_summary."
    if not field.startswith(prefix):
        return scenario, field
    rows = [r for r in tara.get("traceability_and_risk_summary") or []
            if r.get("threat_scenario_id") == scenario["threat_scenario_id"]]
    if len(rows) != 1:
        raise TemplateError(f"{scenario['threat_scenario_id']} has {len(rows)} summary rows")
    return rows[0], field[len(prefix):]


def _text(doc: dict, field: str, where: str) -> str:
    for part in field.split("."):
        if not isinstance(doc, dict) or part not in doc:
            raise TemplateError(f"{where} does not exist")
        doc = doc[part]
    if not isinstance(doc, str):
        raise TemplateError(f"{where} is not text")
    return doc


def _set(doc: dict, field: str, value: str) -> None:
    *head, last = field.split(".")
    for part in head:
        doc = doc[part]
    doc[last] = value


def template_patches(inputs: Inputs, operators: tuple[str, ...] | list[str] = OPERATORS
                     ) -> list[Patch]:
    """The entries of a system and the given operators, as patches. Refuses
    inputs other than the development baseline the entries were written for."""
    want = [e for e in ENTRIES if e["system"] == inputs.system and e["operator"] in operators]
    if not want:
        return []
    pinned = BASELINE_SHA256.get(inputs.system, {})
    if (inputs.tara_sha256, inputs.item_sha256, inputs.spec_sha256) != (
            pinned.get("tara"), pinned.get("item"), pinned.get("spec")):
        raise TemplateError(f"the {inputs.system} I2/I3 entries are written for the baseline "
                            f"{TEMPLATE_BASELINE[:7]}; these inputs differ")
    out = []
    for e in want:
        data = entry_data(e, inputs)
        sha = hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
        out.append(Patch(data["patch_id"], f"{FILE}#{data['patch_id']}", sha, data))
    return out
