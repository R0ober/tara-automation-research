"""Review an item definition in TARAV, then run the generation pipeline on Minerva.

Run from the repository root:

    python3 -m generation.launcher.review_and_submit --item shared/architecture/ota-adas/item-definition.json

TARAV opens in your browser. Nothing is submitted unless you approve the item,
and the item file must not change between approval and submission.
"""

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from generation.launcher import pipeline

GENERATION = Path(__file__).resolve().parents[1]
TARAV = GENERATION / "tarav/bin/tarav"
SUBMIT = GENERATION.parent / "infrastructure/minerva/submit.py"


def review_in_tarav(item: Path) -> subprocess.CompletedProcess:
    """Opens TARAV's review page and waits for the decision.

    Returns:
        The finished TARAV process. On approval it exits with 0 and prints
        the approval record as JSON.
    """
    return subprocess.run(
        [TARAV, "serve", "--review", "--open", "--addr", "127.0.0.1:0", item.resolve()],
        stdout=subprocess.PIPE,
    )


def approve_item(item: Path) -> bytes:
    """Reviews the item in TARAV and returns the exact bytes that were approved.

    Raises:
        ValueError: If TARAV is not built, the item is not approved, or the
            file changed after approval.
    """
    if not TARAV.is_file():
        raise ValueError("Build tarav first: (cd generation/tarav && go build -o bin/tarav ./cmd/tarav)")
    review = review_in_tarav(item)
    if review.returncode != 0:
        raise ValueError("The item was not approved. No job submitted.")
    record = json.loads(review.stdout)
    item_bytes = item.read_bytes()
    if not isinstance(record, dict) or record.get("approved") is not True:
        raise ValueError("Missing approval record. Submission stopped.")
    if hashlib.sha256(item_bytes).hexdigest() != record.get("sha256"):
        raise ValueError("The item changed after approval. Review it again.")
    return item_bytes


def main() -> int:
    parser = argparse.ArgumentParser(description="Review an item definition before submitting a Minerva job.")
    parser.add_argument("--item", required=True, type=Path, help="Item definition to review.")
    parser.add_argument("--job-yaml", type=Path, help="Submit one custom job instead of the generation pipeline.")
    parser.add_argument(
        "--output-root",
        type=Path,
        default=GENERATION.parent / "tmp/minerva",
        help="Parent directory for local pipeline results.",
    )
    parser.add_argument("--verbose", action="store_true", help="Show local job paths and all file transfers.")
    args = parser.parse_args()

    if not args.item.is_file():
        parser.error(f"Expected an item definition at {args.item}")
    if args.job_yaml and not args.job_yaml.is_file():
        parser.error(f"Expected a job file at {args.job_yaml}")
    try:
        item_bytes = approve_item(args.item)
    except ValueError as error:
        parser.exit(1, f"{error}\n")

    if args.job_yaml is None:
        pipeline.run_pipeline(item_bytes, args.output_root, args.verbose)
        return 0

    # A custom job: hand the approved item to the generic Minerva submitter.
    with tempfile.TemporaryDirectory(prefix="tara-reviewed-") as folder:
        (Path(folder) / "item-definition.json").write_bytes(item_bytes)
        command = [sys.executable, SUBMIT, "--job-yaml", args.job_yaml, "--input-dir", folder]
        if args.verbose:
            command.append("--verbose")
        return subprocess.run(command).returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"Review or submission failed: {error}")
    except KeyboardInterrupt:
        sys.exit(130)
