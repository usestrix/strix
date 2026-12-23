# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
import os
import sys


# LiteLLM runs python-dotenv's load_dotenv() when imported, unless
# LITELLM_MODE is set to "PRODUCTION"
os.environ.setdefault("LITELLM_MODE", "PRODUCTION")

if sys.platform == "win32":
    from strix._tokenizers import use_repaired_tokenizers

    use_repaired_tokenizers()
