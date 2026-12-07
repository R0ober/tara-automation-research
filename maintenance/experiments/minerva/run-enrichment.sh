#!/bin/bash
#SBATCH --job-name=maintenance-enrichment
#SBATCH --cpus-per-task=2
#SBATCH --mem=4G
#SBATCH --time=00:10:00
#SBATCH --output=slurm-%j.log

set -eu

mkdir -p output

apptainer exec --writable-tmpfs \
    --env PYTHONPATH=/app/maintenance/src \
    --env PYTHON=/usr/bin/python3 \
    --bind ./output:/app/maintenance/output \
    ./image.sif bash -eu -c '
        umask 022
        cd /app/maintenance
        python3 -m tara_maintenance --config config/maintenance.container.json \
            --output output/nvd-enrichment-report.json
        python3 - <<'"'"'PY'"'"'
import json
import sys

report = json.load(open("output/nvd-enrichment-report.json"))
summary = report["summary"]
expected = {"total": 8, "review_required": 5, "no_review": 3, "unresolved": 0}
paths = sum(
    item.get("evidence", {})
        .get("enrichment", {})
        .get("relationship", {})
        .get("counts", {})
        .get("paths", 0)
    for item in report["recommendations"]
)
print("summary:", summary)
print("priority_order:", report.get("priority_order"))
print("relationship paths:", paths)
ok = summary == expected and len(report.get("priority_order", [])) == 8 and paths == 24
print("enrichment check:", "passed" if ok else "failed")
sys.exit(0 if ok else 1)
PY
    '
