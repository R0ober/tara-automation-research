#!/bin/bash
#SBATCH --job-name=maintenance-pi-nvd
#SBATCH --gres=gpu:L4:1
#SBATCH --cpus-per-task=2
#SBATCH --mem=8G
#SBATCH --time=00:15:00
#SBATCH --output=slurm-%j.log

set -eu

# Demo configuration: the NVD scenario against the 14B model.
# Keep the body below in sync with job.sh.
export MINERVA_SCENARIO="${MINERVA_SCENARIO:-nvd}"
export MINERVA_MODEL_FILE="${MINERVA_MODEL_FILE:-05244aa5d871c661c80082a15d3bce44714d068d-Qwen2.5-14B-Instruct-Q4_K_M.gguf}"
export MINERVA_MODEL_ID="${MINERVA_MODEL_ID:-qwen2.5-14b-instruct}"

assets="${MINERVA_ASSETS_DIR:-$HOME/tara-demo/model-inference/assets}"
runtime="$assets/llama-cli-b12648-cuda.sif"
weights="${MINERVA_MODEL_FILE:-91cad51170dc346986eccefdc2dd33a9da36ead9-qwen2.5-1.5b-instruct-q4_k_m.gguf}"
model_id="${MINERVA_MODEL_ID:-qwen2.5-1.5b-instruct}"
parallel="${MINERVA_PARALLEL:-1}"
ctx_size="${MINERVA_CTX_SIZE:-32768}"
scenario="${MINERVA_SCENARIO:-synthetic}"
runs="${MINERVA_RUNS:-1}"

if [[ ! -s "$runtime" || ! -s "$assets/$weights" ]]; then
    echo "Missing model assets in $assets." >&2
    echo "Run: python3 infrastructure/minerva/submit.py --job-yaml generation/experiments/demo/prepare-assets/job.yaml" >&2
    exit 1
fi

mkdir -p output
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
endpoint="http://127.0.0.1:$port"

apptainer exec --nv --env LD_LIBRARY_PATH=/app:/.singularity.d/libs:/usr/local/cuda/lib64 \
    --bind "$assets:/models:ro" "$runtime" /app/llama serve \
    --model "/models/$weights" --alias "$model_id" --device CUDA0 --gpu-layers 99 \
    --threads 2 --parallel "$parallel" --ctx-size "$ctx_size" --temp 0 --repeat-penalty 1.1 --jinja --host 127.0.0.1 --port "$port" > output/server.log 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" || true' EXIT

until curl --silent --fail --max-time 2 "$endpoint/health" > /dev/null; do
    if ! kill -0 "$server_pid" 2>/dev/null || (( SECONDS >= 90 )); then
        echo "Model server did not become ready. See output/server.log." >&2
        exit 1
    fi
    sleep 1
done

bind_args=(--bind ./output:/app/maintenance/output)
if [[ -d ./input ]]; then
    bind_args+=(--bind ./input:/input:ro)
fi

apptainer exec "${bind_args[@]}" \
    --env PI_CODING_AGENT_DIR=/app/maintenance/output/.pi-agent \
    --env TARA_MAINTENANCE_PROVIDER=llama-cpp \
    --env "TARA_MAINTENANCE_MODEL=$model_id" \
    --env PI_BIN=/usr/local/bin/pi \
    --env PYTHON=/usr/bin/python3 \
    --env PYTHONPATH=/app/maintenance/src \
    ./image.sif bash -eu -c "
        python3 /app/maintenance/experiments/minerva/configure_pi_models.py \
            --endpoint '$endpoint' \
            --model-id '$model_id' \
            --context-window '$ctx_size' \
            --output /app/maintenance/output/.pi-agent/models.json
        cd /app/maintenance
        exec python3 experiments/pi_smoke.py --scenario '$scenario' --runs '$runs'
    "
