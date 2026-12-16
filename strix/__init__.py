import os


# LiteLLM runs python-dotenv's load_dotenv() when imported, unless
# LITELLM_MODE is set to "PRODUCTION"
os.environ.setdefault("LITELLM_MODE", "PRODUCTION")
