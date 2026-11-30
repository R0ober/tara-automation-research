#!/bin/bash
#SBATCH --job-name=tara-stage1
#SBATCH --partition=long
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=2
#SBATCH --mem=32G
#SBATCH --time=01:30:00
#SBATCH --output=slurm-%j.log

set -eu
assets="$HOME/tara-demo/model-inference/assets"
weights=4af51b3542f775b0a8e4b310bfb3f17e01c306c9-Qwen3.8-27B-UD-Q4_K_M.gguf
model=qwen3.8-27b
mkdir -p output
echo "Model: $weights"
if [[ -f input/asset-candidates.json ]]; then
    agent=(consolidate --inventory /input/asset-candidates.json --output /output/consolidated-inventory.json)
else
    agent=(inventory --item /input/item-definition.json --output /output/asset-candidates.json)
fi
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
endpoint="http://127.0.0.1:$port"

apptainer exec --nv --env LD_LIBRARY_PATH=/app:/.singularity.d/libs:/usr/local/cuda/lib64 \
    --bind "$assets:/models:ro" "$assets/llama-cli-b12648-cuda.sif" /app/llama serve \
    --model "/models/$weights" --alias "$model" --device CUDA0 --gpu-layers 99 \
    --parallel 1 --threads 2 --ctx-size 32768 --jinja --host 127.0.0.1 --port "$port" \
    > output/server.log 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" || true' EXIT

until curl --silent --fail --max-time 2 "$endpoint/health" > /dev/null; do
    if ! kill -0 "$server_pid" 2>/dev/null || (( SECONDS >= 180 )); then
        echo "Model server failed to start. See output/server.log." >&2
        exit 1
    fi
    sleep 1
done

apptainer exec --cleanenv --bind ./input:/input:ro --bind ./output:/output \
    --env "OPENAI_BASE_URL=$endpoint/v1" --env "OPENAI_MODEL=$model" \
    ./image.sif python3 -m "tara_generation.agents.stage_1.${agent[0]}" "${agent[@]:1}"
