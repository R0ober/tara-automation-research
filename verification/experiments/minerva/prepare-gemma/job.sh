#!/bin/bash
#SBATCH --job-name=verification-gemma-assets
#SBATCH --partition=long
#SBATCH --cpus-per-task=2
#SBATCH --mem=8G
#SBATCH --time=02:00:00
#SBATCH --output=slurm.log

# Fetch the Gemma 3 27B weights and the llama.cpp CUDA image for reviewer A.
# Same assets directory, naming scheme and lock as
# generation/experiments/demo/prepare-assets/job.sh.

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

# ggml-org/gemma-3-27b-it-GGUF, Q4_K_M; SHA-256 from the Hugging Face LFS pointer.
fetch_weights ggml-org/gemma-3-27b-it-GGUF f94c25afed0072339c5fa3b705a7b4222afe5f62 \
    gemma-3-27b-it-Q4_K_M.gguf edc9aff4d811a285b9157618130b08688b0768d94ee5355b02dc0cb713012e15

# Same image digest as the generation group's prepare-assets job.
runtime=llama-cli-b12648-cuda.sif
if [[ ! -s "$runtime" ]]; then
    apptainer pull --disable-cache "$stage/$runtime" \
        docker://ghcr.io/ggml-org/llama.cpp@sha256:66444ea1e3ea17bff9338524b0e78004f2507de6e9cc39b2fb02897a1ccd9429
    mv "$stage/$runtime" "$runtime"
fi

ls -l "$assets"
sha256sum "f94c25afed0072339c5fa3b705a7b4222afe5f62-gemma-3-27b-it-Q4_K_M.gguf" "$runtime"
echo "Gemma 3 27B weights and CUDA image ready in $assets"
