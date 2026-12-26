#!/bin/bash
#SBATCH --job-name=verification-qwen-assets
#SBATCH --partition=long
#SBATCH --cpus-per-task=2
#SBATCH --mem=8G
#SBATCH --time=03:00:00
#SBATCH --output=slurm.log

# Fetch the weights of the two Qwen models of the focused probe, about 40 GB.
# Same assets directory, naming scheme and lock as prepare-gemma/job.sh. The
# files and SHA-256 values must equal those in experiments/probe/models.json.

set -eu
assets="$HOME/tara-demo/model-inference/assets"
mkdir -p "$assets"
cd "$assets"
exec 9>.prepare.lock
flock 9

# Publish each completed download with a rename on the same filesystem.
stage=$(mktemp -d .prepare-XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
fetch_weights() {
    local repo=$1 revision=$2 file=$3 sha256=$4
    if [[ ! -s "$revision-$file" ]]; then
        curl --fail --location --silent --show-error --retry 2 \
            "https://huggingface.co/$repo/resolve/$revision/$file" -o "$stage/$file"
        echo "$sha256  $stage/$file" | sha256sum --check --strict
        mv "$stage/$file" "$revision-$file"
    fi
}

# ggml-org/Qwen3.8-27B-GGUF, Q4_K_M (19,403,678,976 bytes).
fetch_weights ggml-org/Qwen3.8-27B-GGUF 04022f64f79dd60cc01a1916a0021683f6bf5a06 \
    Qwen3.8-27B-Q4_K_M.gguf 53c76c79094c8f908c185c12a7b341454be014f18bf43f140c4589890657c8cb

# ggml-org/Qwen3.6-35B-A3B-GGUF, Q4_K_M (20,542,732,576 bytes).
fetch_weights ggml-org/Qwen3.6-35B-A3B-GGUF 52f9f9b8052fb9c8b69bba4a95eda0f319ac3d2a \
    Qwen3.6-35B-A3B-Q4_K_M.gguf f4ffe03c9139e6a905a5d346f77d9fabdd179367c3280dfd005d1e75ca5ed8c8

# The llama.cpp image is the one that prepare-gemma/job.sh already fetched.
runtime=llama-cli-b12648-cuda.sif
if [[ ! -s "$runtime" ]]; then
    echo "Missing $assets/$runtime; run prepare-gemma first." >&2
    exit 1
fi

ls -l "$assets"
sha256sum 04022f64f79dd60cc01a1916a0021683f6bf5a06-Qwen3.8-27B-Q4_K_M.gguf \
    52f9f9b8052fb9c8b69bba4a95eda0f319ac3d2a-Qwen3.6-35B-A3B-Q4_K_M.gguf
echo "Qwen weights ready in $assets"
