#!/bin/bash
#SBATCH --job-name=verification-reviewer-a
#SBATCH --partition=long
#SBATCH --gres=gpu:L40s:1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=02:00:00
#SBATCH --output=slurm.log

# LLM reviewer A or B on Minerva: serve Gemma 3 27B with llama-server in this
# job, run the reviewer named by input/run.json (A reviews the cases; B checks
# the findings of the staged source run) with host python3, standard library
# only, against it, and write
# everything to output/. The bundle in input/ comes from stage.py; it holds no
# labels. See README.md in this directory.

set -euo pipefail

assets="${MINERVA_ASSETS_DIR:-$HOME/tara-demo/model-inference/assets}"
image_file=llama-cli-b12648-cuda.sif
image_source="docker://ghcr.io/ggml-org/llama.cpp@sha256:66444ea1e3ea17bff9338524b0e78004f2507de6e9cc39b2fb02897a1ccd9429"
model_repo=ggml-org/gemma-3-27b-it-GGUF
model_revision=f94c25afed0072339c5fa3b705a7b4222afe5f62
model_name=gemma-3-27b-it-Q4_K_M.gguf
model_sha256=edc9aff4d811a285b9157618130b08688b0768d94ee5355b02dc0cb713012e15
model_file="$model_revision-$model_name"
model_alias=gemma-3-27b-it  # must equal "model" in the config
ctx_size=32768
health_timeout_s=300

stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }
job_start=$(stamp)

if [[ ! -s "$assets/$image_file" || ! -s "$assets/$model_file" ]]; then
    echo "Missing model assets in $assets." >&2
    echo "Run: python3 infrastructure/minerva/submit.py --job-yaml verification/experiments/minerva/prepare-gemma/job.yaml" >&2
    exit 1
fi
if [[ ! -f input/run.json ]]; then
    echo "Missing input/run.json; stage the bundle with stage.py and pass --input-dir." >&2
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

# The serving environment, recorded in each run's config.json (--runtime-info).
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

# A key missing from an older run.json reads as empty.
read_run() { python3 -c 'import json, sys; v = json.load(open("input/run.json")).get(sys.argv[1]); print(",".join(v) if isinstance(v, list) else ("" if v is None else v))' "$1"; }
run_id=$(read_run run_id)
split=$(read_run split)
case "$split" in
    dev|test) ;;
    *) echo "run.json names an unknown split: $split" >&2; exit 2 ;;
esac
cases=$(read_run cases)
config="input/$(read_run config)"
with_clean=$(read_run with_clean)
clean_run_id=$(read_run clean_run_id)
reviewer=$(read_run reviewer)
reviewer=${reviewer:-a}
prompt_version=$(read_run prompt_version)
prompt_version=${prompt_version:-v1}
source_run=$(read_run source_run)
case "$reviewer" in
    a) ;;
    b) if [[ -z "$source_run" || ! -f "input/$source_run/config.json" ]]; then
           echo "run.json names reviewer b without a staged source run" >&2; exit 2
       fi ;;
    *) echo "run.json names an unknown reviewer: $reviewer" >&2; exit 2 ;;
esac

review() {
    PYTHONPATH=input/src python3 -m tara_verification.review.llm \
        --split-dir "input/data/$split" --config "$config" --runs-dir output/runs \
        --base-url "$endpoint/v1" --runtime-info output/runtime.json \
        --prompt-version "$prompt_version" "$@"
}

verify() {
    PYTHONPATH=input/src python3 -m tara_verification.review.llm.verify \
        --source-run "input/$source_run" \
        --split-dir "input/data/$split" --config "$config" --runs-dir output/runs \
        --base-url "$endpoint/v1" --runtime-info output/runtime.json \
        --prompt-version "$prompt_version" "$@"
}

rc=0
review_start=$(stamp)
if [[ "$reviewer" == "b" ]]; then
    verify --run-id "$run_id" || rc=$?
else
    review --run-id "$run_id" --cases "$cases" || rc=$?
fi
review_end=$(stamp)
clean_start=""
clean_end=""
if [[ "$with_clean" == "True" ]]; then
    clean_start=$(stamp)
    clean_rc=0
    review --run-id "$clean_run_id" --tara-file input/data/clean/tara.json || clean_rc=$?
    rc=$(( rc > clean_rc ? rc : clean_rc ))
    clean_end=$(stamp)
fi

smi "${gpu_sel[@]}" > output/nvidia-smi-after.txt 2>&1 || true
cat > output/timing.json <<EOF
{
  "job_start": "$job_start",
  "server_start": "$server_start",
  "server_ready": "$server_ready",
  "server_load_s": $load_seconds,
  "split": "$split",
  "reviewer": "$reviewer",
  "review_start": "$review_start",
  "review_end": "$review_end",
  "clean_start": "$clean_start",
  "clean_end": "$clean_end",
  "job_end": "$(stamp)",
  "reviewer_exit_code": $rc
}
EOF
exit "$rc"
