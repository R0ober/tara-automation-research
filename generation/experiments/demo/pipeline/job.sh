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
context_tokens=32768
case "$(cat input/operation)" in
    inventory)
        agent=(stage_1.inventory --item /input/item-definition.json --output /output/asset-candidates.json) ;;
    consolidate)
        agent=(stage_1.consolidate --inventory /input/asset-candidates.json --output /output/consolidated-inventory.json) ;;
    scenarios)
        context_tokens=65536
        agent=(stage_2.batch --item /input/item-definition.json --inventory /input/consolidated-inventory.json
               --output-dir /output --mitre-db /input/mitre_attack.db)
        if [[ -f input/checkpoint.db ]]; then
            agent+=(--resume-from /input/checkpoint.db)
        fi ;;
    *) echo "Unknown job operation" >&2; exit 1 ;;
esac
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
endpoint="http://127.0.0.1:$port"

apptainer exec --nv --env LD_LIBRARY_PATH=/app:/.singularity.d/libs:/usr/local/cuda/lib64 \
    --bind "$assets:/models:ro" "$assets/llama-cli-b12648-cuda.sif" /app/llama serve \
    --model "/models/$weights" --alias "$model" --device CUDA0 --gpu-layers 99 \
    --parallel 1 --threads 2 --ctx-size "$context_tokens" --jinja --host 127.0.0.1 --port "$port" \
    > output/server.log 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" || true' EXIT

until curl --silent --fail --max-time 2 "$endpoint/health" > /dev/null; do
    if ! kill -0 "$server_pid" 2>/dev/null || (( SECONDS >= 600 )); then
        echo "Model server failed to start. See output/server.log." >&2
        exit 1
    fi
    sleep 1
done

apptainer exec --cleanenv --bind ./input:/input:ro --bind ./output:/output \
    --env "OPENAI_BASE_URL=$endpoint/v1" --env "OPENAI_MODEL=$model" \
    ./image.sif python3 -m "tara_generation.agents.${agent[0]}" "${agent[@]:1}"
