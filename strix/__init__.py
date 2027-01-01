import os


# Keep LiteLLM from loading a .env file at import time.
os.environ.setdefault("LITELLM_MODE", "PRODUCTION")
