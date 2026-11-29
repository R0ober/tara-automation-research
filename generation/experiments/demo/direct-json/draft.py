import argparse
import hashlib
import json
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from tara_generation.model_client import create_client, read_model_settings


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, str_min_length=1)
    asset_id: str
    security_property: str
    threat_scenario: str
    damage_id: str
    consequence: str
    assumptions: list[str]


class Draft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item_id: str
    scenarios: list[Scenario] = Field(min_length=1)


PROMPT = """Draft a high-level automotive threat analysis and risk assessment for human review.
Use only the supplied item definition. Copy its item_id. Aim for one scenario per listed asset.
Copy the asset_id, one security property listed for that asset, and a damage_id from that asset.
Describe a possible loss of the property in threat_scenario. Describe the documented impact in consequence.
List any conditions you assumed in assumptions. Use an empty list if none are needed.
Keep scenarios at the level of system effects. Omit attack instructions. Return the draft as JSON."""


def check_references(draft, document):
    errors = []
    if draft.item_id != document["item_definition"]["item_id"]:
        errors.append(f"Unknown item ID {draft.item_id}")
    assets = {asset["asset_id"]: asset for asset in document["assets"]}
    for i, scenario in enumerate(draft.scenarios, start=1):
        asset = assets.get(scenario.asset_id)
        if asset is None:
            errors.append(f"Scenario {i}: unknown asset {scenario.asset_id}")
            continue
        if scenario.security_property not in asset["cybersecurity_properties"]:
            errors.append(f"Scenario {i}: property {scenario.security_property} is not listed for {scenario.asset_id}")
        if scenario.damage_id not in {damage["damage_id"] for damage in asset["damage_scenarios"]}:
            errors.append(f"Scenario {i}: damage {scenario.damage_id} is not listed for {scenario.asset_id}")
    return errors


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Generate and check candidate threat scenarios.")
    parser.add_argument("item", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source = args.item.read_bytes()
    document = json.loads(source)
    url, model = read_model_settings()
    client = create_client(url).with_options(max_retries=0, timeout=240)
    settings = dict(model=model, temperature=0, seed=42,
                    extra_body={"chat_template_kwargs": {"enable_thinking": False}})
    probe = client.chat.completions.create(**settings, max_tokens=64, response_format={"type": "json_object"},
        messages=[{"role": "user", "content": 'Return exactly this JSON object: {"ready":true}'}])
    write_json(args.output / "probe.json", probe.model_dump(exclude_none=True))
    if json.loads(probe.choices[0].message.content or "null") != {"ready": True}:
        raise SystemExit("Model failed the JSON probe. See probe.json.")

    request = dict(**settings, max_tokens=2048,
                   messages=[{"role": "system", "content": PROMPT},
                             {"role": "user", "content": source.decode("utf-8")}],
                   response_format={"type": "json_schema", "json_schema": {
                       "name": "tara_draft", "schema": Draft.model_json_schema()}})
    write_json(args.output / "request.json", request)
    response = client.chat.completions.create(**request)
    write_json(args.output / "response.json", response.model_dump(exclude_none=True))
    choice = response.choices[0]
    errors = []
    if choice.finish_reason != "stop":
        errors.append(f"Unexpected finish reason: {choice.finish_reason}")
    try:
        draft = Draft.model_validate_json(choice.message.content or "")
    except ValidationError as error:
        errors.append(str(error))
    else:
        write_json(args.output / "threat-scenarios.json", draft.model_dump())
        errors.extend(check_references(draft, document))
    write_json(args.output / "validation.json", {
        "model": model, "input_sha256": hashlib.sha256(source).hexdigest(),
        "finish_reason": choice.finish_reason, "errors": errors,
    })
    if errors:
        raise SystemExit("Draft failed validation. See validation.json and response.json.")
    print(f"{model}: {len(draft.scenarios)} scenarios passed the reference checks.")


if __name__ == "__main__":
    main()
