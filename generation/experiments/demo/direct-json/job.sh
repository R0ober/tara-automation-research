#!/bin/bash
#SBATCH --job-name=direct-json
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=2
#SBATCH --mem=32G
#SBATCH --time=00:15:00
#SBATCH --output=slurm-%j.log

set -eu
assets="$HOME/tara-demo/model-inference/assets"
runtime="$assets/llama-cli-b12648-cuda.sif"
sha256sum input/item-definition.json
mkdir -p output

run_model() (
    set -eu
    model=$1
    weights=$2
    dest="output/$model"
    mkdir "$dest"
    test -s "$assets/$weights" || { echo "Missing weights: $weights" >&2; exit 1; }
    port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
    endpoint="http://127.0.0.1:$port"
    echo "Starting $model from $weights"
    apptainer exec --nv --env LD_LIBRARY_PATH=/app:/.singularity.d/libs:/usr/local/cuda/lib64 \
        --bind "$assets:/models:ro" "$runtime" /app/llama serve \
        --model "/models/$weights" --alias "$model" --device CUDA0 --gpu-layers 99 \
        --parallel 1 --threads 2 --ctx-size 16384 --jinja --host 127.0.0.1 --port "$port" \
        > "$dest/server.log" 2>&1 &
    server_pid=$!
    trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" || true' EXIT
    SECONDS=0
    until curl --silent --fail --max-time 2 "$endpoint/health" > /dev/null; do
        if ! kill -0 "$server_pid" 2>/dev/null || (( SECONDS >= 180 )); then
            echo "$model failed to start. See $dest/server.log." >&2
            exit 1
        fi
        sleep 1
    done
    apptainer exec --bind ./input:/input:ro --bind "$dest:/output" \
        --env "OPENAI_BASE_URL=$endpoint/v1" --env "OPENAI_MODEL=$model" \
        ./image.sif python3 -u /app/draft.py /input/item-definition.json /output
)

# Run the second model even if the first one produces an invalid draft.
set +e
run_model qwen2.5-1.5b 91cad51170dc346986eccefdc2dd33a9da36ead9-qwen2.5-1.5b-instruct-q4_k_m.gguf
small=$?
run_model qwen3.8-27b 4af51b3542f775b0a8e4b310bfb3f17e01c306c9-Qwen3.8-27B-UD-Q4_K_M.gguf
large=$?
exit "$((small != 0 || large != 0))"
