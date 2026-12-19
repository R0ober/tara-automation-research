# Run a container job on Minerva

The shared launcher uploads an Apptainer image, an input directory, and a job
script from your laptop. It submits the script to Slurm and prints the remote
run directory and job ID.

## Set up SSH on your laptop

Request Minerva access with your Chalmers CID. Connect to the Chalmers network
or use the Chalmers VPN from off campus. [Minerva access guide](https://git.chalmers.se/karppa/minerva/-/blob/main/README.md#getting-access)

On your laptop, create an SSH key without a passphrase. If
`~/.ssh/id_ed25519` already exists, keep it and skip this command.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -N ""
```

Add these lines to `~/.ssh/config` on your laptop. Create the file if needed.
Replace `YOUR_CID` with your Chalmers username.

```sshconfig
Host minerva
    HostName minerva.cse.chalmers.se
    User YOUR_CID
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
```

Copy the public key to Minerva. Enter your Chalmers password when prompted.

```bash
ssh-copy-id -i ~/.ssh/id_ed25519.pub minerva
```

If you kept an existing key with a passphrase, run `ssh-add ~/.ssh/id_ed25519`
first. Check the connection. This command should print `minerva` without asking
for a password.

```bash
ssh -o BatchMode=yes minerva hostname
```

## Submit a job

From the repository root on your laptop, install the launcher dependencies and
submit the Qwen weight preparation job.

```bash
pip install -r infrastructure/minerva/requirements.txt
python3 infrastructure/minerva/submit.py --job-yaml generation/experiments/demo/prepare-assets/prepare-27b.yaml
```

The launcher uploads the batch script and prints the job ID and remote run
directory. Check the queue with `ssh minerva 'squeue --me'`. After the job
finishes, read `slurm.log` in its remote run directory.

For a custom job, set `script` in the YAML to a batch script beside the job
file. You can also supply a local `image` to upload as `image.sif` and an
`--input-dir` to upload as `input/`.

See the [generation pipeline instructions](../../generation/README.md) to
prepare the runtime, run the reviewed item, and download the results.
