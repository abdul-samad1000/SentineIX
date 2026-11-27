import os


class LocalAIConfig:
    """Local-only Ollama configuration. No cloud credentials are used."""

    OLLAMA_URL = os.getenv('SENTINELX_OLLAMA_URL', 'http://127.0.0.1:11434')
    MODEL = os.getenv('SENTINELX_OLLAMA_MODEL', 'llama3.2:3b')
    TIMEOUT_SECONDS = float(os.getenv('SENTINELX_OLLAMA_TIMEOUT', '20'))
