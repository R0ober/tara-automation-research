#!/bin/bash
# Cross-check annotator on Minerva: serve the model named in input/run.json
# with llama-server in this job, run "crosscheck annotate" (host python3,
# standard library only) on the blind bundle in input/bundle, and write
# everything to output/. job.sh (L4) or job-l40s.sh (L40S) runs this file;
# stage_annotate.py copies it into input/. See ../README.md.

set -euo pipefail

assets="${MINERVA_ASSETS_DIR:-$HOME/tara-demo/model-inference/assets}"
image_file=llama-cli-b12648-cuda.sif
image_source="docker://ghcr.io/ggml-org/llama.cpp@sha256:66444ea1e3ea17bff9338524b0e78004f2507de6e9cc39b2fb02897a1ccd9429"
ctx_size=32768
health_timeout_s=600

stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }
job_start=$(stamp)

if [[ ! -f input/run.json ]]; then
    echo "Missing input/run.json; stage the bundle with stage_annotate.py and pass --input-dir." >&2
    exit 1
fi
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    echo "Host python3 is older than 3.10: $(python3 --version 2>&1)" >&2
    exit 1
fi
read_run() { python3 -c 'import json, sys
v = json.load(open("input/run.json"))
for k in sys.argv[1].split("."):
    v = v[k]
print(" ".join(v) if isinstance(v, list) else ("" if v is None else v))' "$1"; }

run_id=$(read_run run_id)
config="input/$(read_run config)"
model_alias=$(read_run model.alias)
model_repo=$(read_run model.repo)
model_revision=$(read_run model.revision)
read -r -a extra_args <<< "$(read_run server_extra_args)"
# Pinned weights: "<revision>-<file>", as the prepare job stores them.
model_files=()
model_sums=()
while read -r name sum; do
    model_files+=("$model_revision-$name")
    model_sums+=("$sum")
done < <(python3 -c 'import json
for f in json.load(open("input/run.json"))["model"]["files"]:
    print(f["name"], f["sha256"])')
if (( ${#model_files[@]} == 0 )); then
    echo "input/run.json lists no model file." >&2
    exit 1
fi

missing=0
for f in "$image_file" "${model_files[@]}"; do
    [[ -s "$assets/$f" ]] || { echo "Missing $assets/$f" >&2; missing=1; }
done
if (( missing )); then
    echo "Run: python3 infrastructure/minerva/submit.py --job-yaml verification/experiments/minerva/prepare-annotators/job.yaml" >&2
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
# Query only the GPU that Slurm allocated to this job.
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
hash_paths=()
for f in "${model_files[@]}" "$image_file"; do hash_paths+=("$assets/$f"); done
( sha256sum "${hash_paths[@]}" > output/assets.sha256 ) &
hash_pid=$!

port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
endpoint="http://127.0.0.1:$port"
# For a split GGUF, the first part is passed; llama-server finds the others.
server_args=(serve --model "/models/${model_files[0]}" --alias "$model_alias" --device CUDA0
             --gpu-layers 99 --threads "${SLURM_CPUS_PER_TASK:-4}" --ctx-size "$ctx_size"
             --parallel 1 --temp 0 --repeat-penalty 1.0 --jinja
             --host 127.0.0.1 --port "$port" ${extra_args[@]+"${extra_args[@]}"})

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
smi "${gpu_sel[@]}" --query-compute-apps=gpu_uuid,pid,process_name,used_memory --format=csv \
    > output/gpu-apps.csv 2>&1 || true
curl --silent --max-time 5 "$endpoint/props" > output/server-props.json || true

wait "$hash_pid"
for i in "${!model_files[@]}"; do
    path="$assets/${model_files[$i]}"
    actual=$(awk -v f="$path" '$2 == f {print $1}' output/assets.sha256)
    if [[ "$actual" != "${model_sums[$i]}" ]]; then
        echo "SHA-256 of ${model_files[$i]} is $actual, not the pinned ${model_sums[$i]}." >&2
        exit 1
    fi
done
image_sha=$(awk -v f="$assets/$image_file" '$2 == f {print $1}' output/assets.sha256)

# The serving environment, recorded in the run's config.json (--runtime-info).
export model_repo model_revision image_file image_source image_sha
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
model = json.load(open("input/run.json", encoding="utf-8"))["model"]
e = os.environ
# file and sha256 name the file llama-server was given (the first part of a
# split GGUF), as the reviewer job records them; files lists every part. All
# parts were checked against their pinned SHA-256 before this point.
first = model["files"][0]
json.dump({
    "model": {"file": f'{e["model_revision"]}-{first["name"]}', "sha256": first["sha256"],
              "repo": e["model_repo"], "revision": e["model_revision"],
              "files": [{"file": f["name"], "sha256": f["sha256"]} for f in model["files"]]},
    "llama_image": {"file": e["image_file"], "source": e["image_source"],
                    "sha256": e["image_sha"]},
    "gpu": (gpus[0] if len(gpus) == 1 else gpus) or gpu_text.strip() or "unknown",
    "gpu_allocation": {"slurm_job_gpus": e.get("gpu_index") or None,
                       "cuda_visible_devices": e.get("CUDA_VISIBLE_DEVICES")},
    "gpu_processes_after_load": apps,
    "server_args": sys.argv[1:],
    "server_props": props,
    "slurm": {"job_id": e.get("SLURM_JOB_ID"), "node": e.get("SLURMD_NODENAME"),
              "partition": e.get("SLURM_JOB_PARTITION")},
    "server_start": e["server_start"], "server_ready": e["server_ready"],
    "server_load_s": int(e["load_seconds"]),
}, sys.stdout, indent=2)
print()
PY

rc=0
annotate_start=$(stamp)
PYTHONPATH=input/src python3 -m tara_verification.crosscheck annotate \
    --bundle input/bundle --config "$config" --run-id "$run_id" --runs-dir output/runs \
    --base-url "$endpoint/v1" --runtime-info output/runtime.json || rc=$?
annotate_end=$(stamp)

smi "${gpu_sel[@]}" > output/nvidia-smi-after.txt 2>&1 || true
cat > output/timing.json <<EOF
{
  "job_start": "$job_start",
  "server_start": "$server_start",
  "server_ready": "$server_ready",
  "server_load_s": $load_seconds,
  "annotate_start": "$annotate_start",
  "annotate_end": "$annotate_end",
  "job_end": "$(stamp)",
  "annotate_exit_code": $rc
}
EOF
exit "$rc"
