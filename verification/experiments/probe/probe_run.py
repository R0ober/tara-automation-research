"""Send the requests of a probe bundle to a model server (runs on Minerva).

    python3 input/probe_run.py --input input --out output --base-url URL

Reads run.json and requests.json only. Writes one file per request to
<out>/responses/. A request with an answer is not sent again, so an
interrupted job can continue. No answer is retried because of its content.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

if (Path(__file__).resolve().parent / "src").is_dir():
    sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from tara_verification.review.llm.client import (  # noqa: E402
    ClientError, ModelConfig, OpenAIClient)
from tara_verification.review.run_record import utc_now, write_json  # noqa: E402


def run_requests(requests: list[dict], client, out: Path, log=None) -> int:
    """Return the number of failed requests."""
    failed = 0
    for i, r in enumerate(requests, 1):
        path = out / "responses" / f"{r['id']}.json"
        if path.exists() and json.loads(path.read_text("utf-8")).get("error") is None:
            continue
        record = {"id": r["id"], "started_at": utc_now(), "error": None, "completion": None}
        try:
            c = client.complete(r["messages"], case_id=r["id"], **r["params"])
            record["completion"] = c.to_dict()
        except ClientError as exc:
            record["error"] = f"{type(exc).__name__}: {exc}"
            failed += 1
        record["finished_at"] = utc_now()
        write_json(path, record)
        if log:
            usage = (record["completion"] or {}).get("usage") or {}
            log(f"{i}/{len(requests)} {r['id']}: "
                + (record["error"] or f"{usage.get('completion_tokens')} tokens, "
                                      f"{record['completion']['latency_s']:.0f} s"))
    return failed


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--input", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--base-url", required=True)
    a = p.parse_args(argv)
    run = json.loads((a.input / "run.json").read_text("utf-8"))
    data = (a.input / "requests.json").read_bytes()
    if hashlib.sha256(data).hexdigest() != run["requests_sha256"]:
        print("error: requests.json does not match run.json", file=sys.stderr)
        return 2
    config = ModelConfig(backend="openai", model=run["model"]["alias"],
                         context_tokens=run["context_tokens"], base_url=a.base_url,
                         timeout_s=1800, max_retries=1, backoff_s=5.0)
    failed = run_requests(json.loads(data), OpenAIClient(config), a.out,
                          log=lambda m: print(m, file=sys.stderr, flush=True))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
