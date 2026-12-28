#!/bin/bash
#SBATCH --job-name=verification-reviewer-d
#SBATCH --partition=long
#SBATCH --gres=gpu:L40s:1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=02:00:00
#SBATCH --output=slurm.log

# Reviewer D on Minerva: serve the model that input/run.json names and fill the
# answer store of every run in input/runs/ (checkers, or reviewer B on their
# findings). The bundle comes from stage_d.py and holds no labels. The server part follows experiments/minerva/job.sh,
# with the same image and server arguments.

set -euo pipefail

if [[ ! -f input/run.json ]]; then
    echo "Missing input/run.json; build the bundle with stage_d.py and pass --input-dir." >&2
    exit 1
fi
read_run() { python3 -c 'import json, sys
v = json.load(open("input/run.json"))
for k in sys.argv[1].split("."): v = v[k]
print(" ".join(v) if isinstance(v, list) else v)' "$1"; }

assets="${MINERVA_ASSETS_DIR:-$HOME/tara-demo/model-inference/assets}"
image_file=llama-cli-b12648-cuda.sif
image_source="docker://ghcr.io/ggml-org/llama.cpp@sha256:66444ea1e3ea17bff9338524b0e78004f2507de6e9cc39b2fb02897a1ccd9429"
model_repo=$(read_run model.repo)
model_revision=$(read_run model.revision)
model_name=$(read_run model.file)
model_sha256=$(read_run model.sha256)
model_file="$model_revision-$model_name"
model_alias=$(read_run model.alias)
ctx_size=$(read_run context_tokens)
health_timeout_s=600

stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }
job_start=$(stamp)

if [[ ! -s "$assets/$image_file" || ! -s "$assets/$model_file" ]]; then
    echo "Missing model assets in $assets." >&2
    echo "Run prepare-gemma or prepare-qwen (verification/experiments/minerva/) first." >&2
    exit 1
fi
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    echo "Host python3 is older than 3.10: $(python3 --version 2>&1)" >&2
    exit 1
fi

mkdir -p output
cp input/run.json output/run.json

# nvidia-smi may only exist inside the container (apptainer --nv binds it).
smi() {
    if command -v nvidia-smi > /dev/null; then
        nvidia-smi "$@"
    else
        apptainer exec --nv "$assets/$image_file" nvidia-smi "$@"
    fi
}
# Nodes are shared and nvidia-smi sees every GPU on the node; query only the
# one Slurm allocated to this job (nvidia-smi indices are physical, as in
# SLURM_JOB_GPUS).
gpu_index="${SLURM_STEP_GPUS:-${SLURM_JOB_GPUS:-}}"
gpu_sel=()
if [[ -n "$gpu_index" ]]; then
    gpu_sel=(-i "$gpu_index")
else
    echo "Warning: SLURM_JOB_GPUS is not set; GPU records cover every GPU on the node." >&2
fi
smi "${gpu_sel[@]}" > output/nvidia-smi-before.txt 2>&1 || true
smi "${gpu_sel[@]}" --query-gpu=index,name,memory.total,driver_version,uuid --format=csv \
    > output/gpu.csv 2>&1 || true

# Hash the weights and the image while the model loads.
( sha256sum "$assets/$model_file" "$assets/$image_file" > output/assets.sha256 ) &
hash_pid=$!

port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
endpoint="http://127.0.0.1:$port"
server_args=(serve --model "/models/$model_file" --alias "$model_alias" --device CUDA0
             --gpu-layers 99 --threads "${SLURM_CPUS_PER_TASK:-4}" --ctx-size "$ctx_size"
             --parallel 1 --temp 0 --repeat-penalty 1.0 --jinja
             --host 127.0.0.1 --port "$port")

server_start=$(stamp)
SECONDS=0
apptainer exec --nv --env LD_LIBRARY_PATH=/app:/.singularity.d/libs:/usr/local/cuda/lib64 \
    --bind "$assets:/models:ro" "$assets/$image_file" /app/llama "${server_args[@]}" \
    > output/server.log 2>&1 &
server_pid=$!
smi "${gpu_sel[@]}" --query-gpu=timestamp,index,memory.used,memory.total,utilization.gpu \
    --format=csv -l 10 > output/gpu-usage.csv 2>&1 &
monitor_pid=$!
cleanup() {
    kill "$monitor_pid" 2>/dev/null || true
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
}
trap cleanup EXIT

until curl --silent --fail --max-time 2 "$endpoint/health" > /dev/null; do
    if ! kill -0 "$server_pid" 2>/dev/null || (( SECONDS >= health_timeout_s )); then
        echo "Model server did not become ready within ${health_timeout_s}s. See output/server.log." >&2
        exit 1
    fi
    sleep 2
done
server_ready=$(stamp)
load_seconds=$SECONDS
smi "${gpu_sel[@]}" > output/nvidia-smi-loaded.txt 2>&1 || true
# Cross-check: the model server should be the process on the allocated GPU.
smi "${gpu_sel[@]}" --query-compute-apps=gpu_uuid,pid,process_name,used_memory --format=csv \
    > output/gpu-apps.csv 2>&1 || true
curl --silent --max-time 5 "$endpoint/props" > output/server-props.json || true

wait "$hash_pid"
actual_sha=$(awk -v f="$assets/$model_file" '$2 == f {print $1}' output/assets.sha256)
image_sha=$(awk -v f="$assets/$image_file" '$2 == f {print $1}' output/assets.sha256)
if [[ "$actual_sha" != "$model_sha256" ]]; then
    echo "Model SHA-256 $actual_sha does not match the pinned $model_sha256." >&2
    exit 1
fi

# The serving environment, recorded in each run's config.json by assemble.
export model_file model_repo model_revision actual_sha image_file image_source image_sha
export server_start server_ready load_seconds gpu_index
python3 - "${server_args[@]}" > output/runtime.json <<'PY'
import csv, io, json, os, sys
gpu_text = open("output/gpu.csv", encoding="utf-8", errors="replace").read()
rows = list(csv.reader(io.StringIO(gpu_text)))
gpus = [dict(zip(["index", "name", "memory_total", "driver_version", "uuid"],
                 [c.strip() for c in r])) for r in rows[1:] if len(r) >= 5]
apps_text = open("output/gpu-apps.csv", encoding="utf-8", errors="replace").read()
apps = [dict(zip(["gpu_uuid", "pid", "process_name", "used_memory"], [c.strip() for c in r]))
        for r in list(csv.reader(io.StringIO(apps_text)))[1:] if len(r) >= 4]
try:
    props = json.load(open("output/server-props.json", encoding="utf-8"))
except (OSError, ValueError) as exc:
    props = {"error": f"cannot read /props: {exc}"}
e = os.environ
json.dump({
    "model": {"file": e["model_file"], "repo": e["model_repo"],
              "revision": e["model_revision"], "sha256": e["actual_sha"]},
    "llama_image": {"file": e["image_file"], "source": e["image_source"],
                    "sha256": e["image_sha"]},
    "gpu": (gpus[0] if len(gpus) == 1 else gpus) or gpu_text.strip() or "unknown",
    "gpu_allocation": {"slurm_job_gpus": e.get("gpu_index") or None,
                       "cuda_visible_devices": e.get("CUDA_VISIBLE_DEVICES")},
    "gpu_processes_after_load": apps,
    "server_args": sys.argv[1:],
    "server_props": props,  # full /props answer: server defaults, n_ctx, slots, build
    "slurm": {"job_id": e.get("SLURM_JOB_ID"), "node": e.get("SLURMD_NODENAME"),
              "partition": e.get("SLURM_JOB_PARTITION")},
    "server_start": e["server_start"], "server_ready": e["server_ready"],
    "server_load_s": int(e["load_seconds"]),
}, sys.stdout, indent=2)
print()
PY

rc=0
answer_start=$(stamp)
shard=$(read_run shard)
read -ra run_ids <<< "$(read_run run_ids)"
read -ra run_configs <<< "$(read_run run_configs)"
read -ra run_modules <<< "$(read_run run_modules)"
for i in "${!run_ids[@]}"; do
    run_id="${run_ids[$i]}"
    config="input/${run_configs[$i]}"
    answers="output/runs/$run_id/answers"
    mkdir -p "$answers"
    # Answers of an earlier job of the same run are not asked for again.
    if [[ -d "input/runs/$run_id/answers" ]]; then
        cp -r "input/runs/$run_id/answers/." "$answers/"
    fi
    PYTHONPATH=input/src python3 -m "tara_verification.review.llm.${run_modules[$i]}" answer \
        --requests "input/runs/$run_id/requests.json" --config "$config" \
        --answers "$answers" --base-url "$endpoint/v1" --shard "$shard" || rc=$?
done
answer_end=$(stamp)

smi "${gpu_sel[@]}" > output/nvidia-smi-after.txt 2>&1 || true
cat > output/timing.json <<EOF
{
  "job_start": "$job_start",
  "server_start": "$server_start",
  "server_ready": "$server_ready",
  "server_load_s": $load_seconds,
  "answer_start": "$answer_start",
  "answer_end": "$answer_end",
  "job_end": "$(stamp)",
  "exit_code": $rc
}
EOF
exit "$rc"
