"""The model providers a prompt can be sent to."""

from guardrails.providers import anthropic, azure_openai, gemini, ollama, openai

# model_provider value -> module with the contract described in base.py
MODEL_PROVIDERS = {
    "azure": azure_openai,
    "gemini": gemini,
    "ollama": ollama,
    "anthropic": anthropic,
    "openai": openai,
}
