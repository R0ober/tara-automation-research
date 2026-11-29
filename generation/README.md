# Generation

Contributors: Robin, Lucas

## Scope

This subproject generates TARA content from the shared reference architecture:

- Threat scenario identification.
- Attack-tree generation.
- Formal analysis tools.
- Agentic (LLM-based) experiments.

## Current status

Stage 1 reads an item definition and calls tools through a model server.
The Stage 1 loop and its tool schemas live in `src/tara_generation/agents/stage_1/`.
The Python functions that read the item, query the indexes, and save scenarios live in `src/tara_generation/tools/`.

## Planned implementation

Not yet defined. Record important technical decisions as ADRs in
[`docs/decisions/`](docs/decisions/). Use the [ADR template](../docs/adr-template.md).

## Run Stage 1 locally

From the repository root, install the package in your active virtual environment.

```bash
pip install -e ./generation/
```

Start a model server and prepare the Stage 1 databases before running the agent.
For a local Ollama server with the `qwen3.5-65k` model, run this command from the repository root.

```bash
(
  cd generation
  OPENAI_BASE_URL=http://localhost:11434/v1 OPENAI_MODEL=qwen3.5-65k \
    python3 agents/stage_1_agent.py --item ../shared/architecture/bbw/item-definition.json
)
```

Use `--item` to select another item. If the server requires an API key, set
`OPENAI_API_KEY` in the environment.

## Tests

Run the generation tests from the repository root using the same environment.

```bash
python3 -m unittest discover -s generation/tests
```

## Known limitations

Not yet defined.
