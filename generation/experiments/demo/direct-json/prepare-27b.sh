#!/bin/bash
#SBATCH --job-name=qwen38-weights
#SBATCH --cpus-per-task=1
#SBATCH --mem=2G
#SBATCH --time=00:30:00
#SBATCH --output=slurm.log

set -eu
assets="$HOME/tara-demo/model-inference/assets"
revision=4af51b3542f775b0a8e4b310bfb3f17e01c306c9
file=Qwen3.8-27B-UD-Q4_K_M.gguf
digest=1bce504dfecd84153666928a41d8a66706f0158d3a317bc5196b72819d7dc529
mkdir -p "$assets"
cd "$assets"
exec 9>.prepare.lock
flock 9
if [[ -f "$revision-$file" ]]; then
    echo "$digest  $revision-$file" | sha256sum --check
    exit
fi
stage=$(mktemp .qwen38-XXXXXXXX)
trap 'rm -f -- "$stage"' EXIT
curl --fail --location --silent --show-error --retry 2 \
    "https://huggingface.co/unsloth/Qwen3.8-27B-GGUF/resolve/$revision/$file" -o "$stage"
echo "$digest  $stage" | sha256sum --check
mv "$stage" "$revision-$file"
