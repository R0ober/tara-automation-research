#!/bin/bash
#SBATCH --job-name=verification-annotator-assets
#SBATCH --partition=long
#SBATCH --cpus-per-task=2
#SBATCH --mem=8G
#SBATCH --time=03:00:00
#SBATCH --output=slurm.log

# Fetch the weights of the two cross-check annotator models and the llama.cpp
# CUDA image. Same assets directory, naming scheme and lock as
# prepare-gemma/job.sh. The files and SHA-256 values must equal those in
# annotate/annotators.json.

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

# Qwen/Qwen2.5-14B-Instruct-GGUF, Q4_K_M in three parts (about 9.0 GB).
# llama-server loads the first part and finds the others by name.
qwen_rev=b466e1f8c07172155743e8e1307507d8a4f91fbd
fetch_weights Qwen/Qwen2.5-14B-Instruct-GGUF "$qwen_rev" \
    qwen2.5-14b-instruct-q4_k_m-00001-of-00003.gguf a09ea5e7b1eafb1b30b241726c3cc3c905c96f14ad41e246ffa5f44e53904f68
fetch_weights Qwen/Qwen2.5-14B-Instruct-GGUF "$qwen_rev" \
    qwen2.5-14b-instruct-q4_k_m-00002-of-00003.gguf 21b9457d079680d284e90ef69607c4b2d8ef64a09d4729cb7b5e1357bdba41ae
fetch_weights Qwen/Qwen2.5-14B-Instruct-GGUF "$qwen_rev" \
    qwen2.5-14b-instruct-q4_k_m-00003-of-00003.gguf c8d37006760a387a35216e070e6664d7da927f10be8eb870fef2e3d4833d9976

# unsloth/Mistral-Small-3.2-24B-Instruct-2506-GGUF, Q4_K_M (about 14.3 GB).
fetch_weights unsloth/Mistral-Small-3.2-24B-Instruct-2506-GGUF b750ec2299225e492f1bd27cab88a0a595fa848f \
    Mistral-Small-3.2-24B-Instruct-2506-Q4_K_M.gguf a3cc56310807ed0d145eaf9f018ccda9ae7ad8edb41ec870aa2454b0d4700b3c

# Same image digest as prepare-gemma and the generation group's prepare-assets job.
runtime=llama-cli-b12648-cuda.sif
if [[ ! -s "$runtime" ]]; then
    apptainer pull --disable-cache "$stage/$runtime" \
        docker://ghcr.io/ggml-org/llama.cpp@sha256:66444ea1e3ea17bff9338524b0e78004f2507de6e9cc39b2fb02897a1ccd9429
    mv "$stage/$runtime" "$runtime"
fi

ls -l "$assets"
echo "Annotator weights and CUDA image ready in $assets"
