# Generation

The launcher reviews the item in TARAV. After approval, Minerva generates
asset candidates, consolidates the inventory, and identifies threat scenarios.
The launcher downloads the SQLite database and JSON report to the local run directory.

## Prepare Minerva

Set up the [Minerva SSH connection](../infrastructure/minerva/README.md).
From the repository root, submit the runtime and model preparation jobs.
Run the pipeline after both jobs complete.

```bash
pip install -r infrastructure/minerva/requirements.txt
python3 infrastructure/minerva/submit.py --job-yaml generation/experiments/demo/prepare-assets/job.yaml
python3 infrastructure/minerva/submit.py --job-yaml generation/experiments/demo/prepare-assets/prepare-27b.yaml
```

## Run the pipeline

Build TARAV and the client image on your laptop. Rebuild the image when the
generation package changes.

```bash
(cd generation/tarav && go build -o bin/tarav ./cmd/tarav)
(cd generation/experiments/demo && apptainer build pipeline/client.sif pipeline/client.def)
python3 generation/review_and_submit.py --item shared/architecture/ota-adas/item-definition.json
```

Keep the launcher running while the jobs execute. It prints each job ID and
download location. To run Stage 2 again from an existing Stage 1 run, use
`python3 generation/orchestrator.py --run-dir <run-directory>`.

To recover failed or unfinished assets, use the same Stage 1 run directory and
add `--resume-from <previous-stage2-directory>/scenarios.db`. Recovery writes
to a new directory. Each asset's JSON entry lists its attempts and outcomes.

## Test locally

```bash
pip install -e ./generation
python3 -m unittest discover -s generation/tests
```
