"""Helpers for hashing and safely writing files."""

import hashlib
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any


def sha256_hex(data: bytes) -> str:
    """Returns the SHA-256 digest of ``data`` as 64 lowercase hex characters."""
    return hashlib.sha256(data).hexdigest()


def sha256_of_file(path: Path) -> str:
    """Returns the SHA-256 digest of a file's exact bytes."""
    return sha256_hex(path.read_bytes())


def write_json_atomically(path: Path, data: Any, *, must_not_exist: bool = False) -> None:
    """Writes ``data`` as indented UTF-8 JSON, so readers never see half a file.

    The JSON is first written to a temporary file in the same folder, then
    moved into place in one step. If the program stops halfway, ``path`` still
    holds the previous complete version (or does not exist).

    Args:
        path: The file to write. Its folder must exist.
        data: Any JSON-serialisable value.
        must_not_exist: If true, refuse to overwrite an existing file.

    Raises:
        FileExistsError: If ``must_not_exist`` is true and ``path`` exists.
    """
    stream = NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            json.dump(data, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        if must_not_exist:
            # Unlike replace(), link() fails if the target already exists.
            os.link(temporary, path)
        else:
            temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
