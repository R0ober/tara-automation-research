#!/bin/bash
#SBATCH --job-name=verification-annotator
#SBATCH --partition=long
#SBATCH --gres=gpu:L40s:1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=03:00:00
#SBATCH --output=slurm.log

# One cross-check annotator on one L40s GPU. The work is in annotate.sh, which
# stage_annotate.py copies into input/ together with the bundle.
exec bash input/annotate.sh
