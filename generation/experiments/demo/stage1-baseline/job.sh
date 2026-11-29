#!/bin/bash
#SBATCH --job-name=generation-stage1-baseline
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=2
#SBATCH --mem=6G
#SBATCH --time=00:10:00
#SBATCH --output=slurm-%j.log

set -eu

assets="$HOME/tara-demo/model-inference/assets"
if [[ ! -f input/item-definition.json ]]; then
    echo "Pass --input-dir with a directory containing item-definition.json." >&2
    exit 1
fi
revision=91cad51170dc346986eccefdc2dd33a9da36ead9
weights="$revision-qwen2.5-1.5b-instruct-q4_k_m.gguf"
mkdir -p output
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
endpoint="http://127.0.0.1:$port"
model_alias=item-model

apptainer exec --nv --env LD_LIBRARY_PATH=/app:/.singularity.d/libs:/usr/local/cuda/lib64 \
    --bind "$assets:/models:ro" "$assets/llama-cli-b12648-cuda.sif" /app/llama serve \
    --model "/models/$weights" --alias "$model_alias" --device CUDA0 --gpu-layers 99 \
    --threads 2 --ctx-size 32768 --jinja --host 127.0.0.1 --port "$port" > output/server.log 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" || true' EXIT

until curl --silent --fail --max-time 2 "$endpoint/health" > /dev/null; do
    if ! kill -0 "$server_pid" 2>/dev/null || (( SECONDS >= 90 )); then
        echo "Model server did not become ready. See output/server.log." >&2
        exit 1
    fi
    sleep 1
done

echo "Model: $weights"
sha256sum input/item-definition.json
apptainer exec --pwd /app --bind ./input:/input:ro --bind ./output:/output \
    --env "OPENAI_BASE_URL=$endpoint/v1" --env "OPENAI_MODEL=$model_alias" \
    ./image.sif python3 -u -m tara_generation.agents.stage_1.agent --item /input/item-definition.json \
    --first-scenario-db /output/tara_scenarios.db
