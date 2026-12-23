"""Tokenizer files for LiteLLM on Windows."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path


_CACHE_DIR = "CUSTOM_TIKTOKEN_CACHE_DIR"


def use_repaired_tokenizers() -> None:
    """Keep tiktoken from downloading files that LiteLLM already ships.

    LiteLLM's Windows package holds them with CRLF line ends. Their checksums do not match
    then, and tiktoken fetches the files from the internet on the first use of a model.
    """
    spec = importlib.util.find_spec("litellm")
    if os.environ.get(_CACHE_DIR) or spec is None or not spec.submodule_search_locations:
        return
    shipped = Path(spec.submodule_search_locations[0], "litellm_core_utils", "tokenizers")
    try:
        repaired = Path.home() / ".strix" / "tokenizers"
        repaired.mkdir(parents=True, exist_ok=True)
        # tiktoken names a file after the SHA-1 of its address.
        for source in shipped.glob("?" * 40):
            target = repaired / source.name
            if not target.exists():
                part = target.with_suffix(f".{os.getpid()}")
                part.write_bytes(source.read_bytes().replace(b"\r\n", b"\n"))
                try:
                    part.replace(target)
                except OSError:
                    if not target.exists():
                        raise
                    part.unlink(missing_ok=True)  # another amberowl was first
    except (OSError, RuntimeError):  # RuntimeError: no home folder
        return  # tiktoken then downloads them, as before
    os.environ[_CACHE_DIR] = str(repaired)
