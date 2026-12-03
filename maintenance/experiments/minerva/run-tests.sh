#!/bin/bash
#SBATCH --job-name=maintenance-tests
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
        python3 -m unittest discover -s tests -v \
            > /app/maintenance/output/python-tests.txt 2>&1 || true
        node --test tests/test_pi_runner.mjs tests/test_pi_index.mjs \
            > /app/maintenance/output/node-tests.txt 2>&1 || true
    '

echo "--- python ---"
tail -n 5 output/python-tests.txt
echo "--- node ---"
tail -n 8 output/node-tests.txt
