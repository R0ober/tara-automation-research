#!/bin/bash
# Runs one generation job on Minerva: starts a local model server on the GPU,
# then runs one tara_generation module against it.
#
# The launcher (generation/launcher/) uploads this script with:
#   input/operation   which job to run: inventory, consolidate, scenarios or attack_paths
#   input/...         the job's input files
#   image.sif         the client image built from client.def
# Results are written to output/. Keep the file names in sync with
# generation/launcher/jobs.py.
#
#SBATCH --job-name=tara-stage1
#SBATCH --partition=long
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=2
#SBATCH --mem=32G
#SBATCH --time=01:30:00
#SBATCH --output=slurm-%j.log

set -eu

# --- Model server settings --------------------------------------------------------
assets="$HOME/tara-demo/model-inference/assets"
weights=4af51b3542f775b0a8e4b310bfb3f17e01c306c9-Qwen3.8-27B-UD-Q4_K_M.gguf
model=qwen3.8-27b
context_tokens=32768  # The scenarios job needs a larger context; see below.

mkdir -p output
echo "Model: $weights"

# --- Pick the module and arguments for this job -----------------------------------
case "$(cat input/operation)" in
    inventory)
        module=tara_generation.asset_identification.candidates
        args=(--item /input/item-definition.json --output /output/asset-candidates.json) ;;
    consolidate)
        module=tara_generation.asset_identification.consolidate
        args=(--inventory /input/asset-candidates.json --output /output/consolidated-inventory.json) ;;
    scenarios)
        module=tara_generation.threat_scenarios.batch
        context_tokens=65536
        args=(--item /input/item-definition.json --inventory /input/consolidated-inventory.json
              --output-dir /output --mitre-db /input/mitre_attack.db)
        if [[ -f input/checkpoint.db ]]; then
            args+=(--resume-from /input/checkpoint.db)
        fi ;;
    attack_paths)
        module=tara_generation.attack_path.batch
        # Room for a ~25k-token prompt plus a 64k-token reply (config.ATTACK_PATH_CHAT).
        context_tokens=98304
        cp input/scenarios.db output/scenarios.db
        args=(--item /input/item-definition.json --database /output/scenarios.db
              --output /output/attack-trees.json) ;;
    risk_treatment)
        module=tara_generation.impact_determination.batch
        context_tokens=98304
        args=(--item /input/item-definition.json --trees /input/attack-trees.json
              --output /output/tara-report.json) ;;
    *) echo "Unknown job operation" >&2; exit 1 ;;
esac

# --- Start the model server on a free local port ----------------------------------
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
endpoint="http://127.0.0.1:$port"

apptainer exec --nv --env LD_LIBRARY_PATH=/app:/.singularity.d/libs:/usr/local/cuda/lib64 \
    --bind "$assets:/models:ro" "$assets/llama-cli-b12648-cuda.sif" /app/llama serve \
    --model "/models/$weights" --alias "$model" --device CUDA0 --gpu-layers 99 \
    --parallel 1 --threads 2 --ctx-size "$context_tokens" --jinja --host 127.0.0.1 --port "$port" \
    > output/server.log 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" || true' EXIT

# Wait up to 10 minutes for the server to load the model.
until curl --silent --fail --max-time 2 "$endpoint/health" > /dev/null; do
    if ! kill -0 "$server_pid" 2>/dev/null || (( SECONDS >= 600 )); then
        echo "Model server failed to start. See output/server.log." >&2
        exit 1
    fi
    sleep 1
done

# --- Run the job in the client image ----------------------------------------------
apptainer exec --cleanenv --bind ./input:/input:ro --bind ./output:/output \
    --env "OPENAI_BASE_URL=$endpoint/v1" --env "OPENAI_MODEL=$model" \
    ./image.sif python3 -m "$module" "${args[@]}"
