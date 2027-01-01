"""Which settings exist: their form fields, keys, labels and rules."""


# Endpoint URLs that receive a saved API key. They stay readable in the
# database but carry an HMAC bound to the key name (secure_settings.sign), so a
# database write cannot point a saved key at another host.
INTEGRITY_SETTING_KEYS = frozenset({"AZURE_OPENAI_ENDPOINT", "AZURE_CONTENT_SAFETY_ENDPOINT"})

# Settings form fields -> Settings keys.
SECRET_SETTING_FIELDS = [
    ("api_key", "DEMO_API_KEY"),
    ("openai_api_key", "OPENAI_API_KEY"),
    ("azure_openai_api_key", "AZURE_OPENAI_API_KEY"),
    ("gemini_api_key", "GEMINI_API_KEY"),
    ("anthropic_api_key", "ANTHROPIC_API_KEY"),
    ("azure_cs_key", "AZURE_CONTENT_SAFETY_KEY"),
]
PLAIN_SETTING_FIELDS = [
    ("project_id", "DEMO_PROJECT_ID"),
    ("azure_openai_endpoint", "AZURE_OPENAI_ENDPOINT"),
    ("azure_openai_deployment", "AZURE_OPENAI_DEPLOYMENT"),
    ("ollama_api_url", "OLLAMA_API_URL"),
    ("ollama_timeout", "OLLAMA_TIMEOUT"),
    ("azure_cs_endpoint", "AZURE_CONTENT_SAFETY_ENDPOINT"),
]
URL_SETTING_FIELDS = {"azure_openai_endpoint", "ollama_api_url", "azure_cs_endpoint"}
# These URLs receive an API key in a header: https only (Ollama has no key).
HTTPS_ONLY_FIELDS = {"azure_openai_endpoint", "azure_cs_endpoint"}
# (field of the endpoint, its key, field of the API key sent there, its key)
KEYED_ENDPOINT_FIELDS = (
    ("azure_openai_endpoint", "AZURE_OPENAI_ENDPOINT",
     "azure_openai_api_key", "AZURE_OPENAI_API_KEY"),
    ("azure_cs_endpoint", "AZURE_CONTENT_SAFETY_ENDPOINT",
     "azure_cs_key", "AZURE_CONTENT_SAFETY_KEY"),
)
# Used, and shown on the Settings page, when nothing is set.
AZURE_OPENAI_DEFAULT_DEPLOYMENT = "gpt-4o-mini-2024-07-18"
OLLAMA_DEFAULT_URL = "http://localhost:11434"
OLLAMA_TIMEOUT_RANGE = (1, 3600)
SETTING_LABELS = {
    "api_key": "AI Guardrails API key",
    "openai_api_key": "OpenAI API key",
    "azure_openai_api_key": "Azure OpenAI API key",
    "gemini_api_key": "Gemini API key",
    "anthropic_api_key": "Anthropic API key",
    "azure_cs_key": "Azure Content Safety key",
    "project_id": "Project ID",
    "azure_openai_endpoint": "Azure OpenAI endpoint",
    "azure_openai_deployment": "Azure OpenAI deployment",
    "ollama_api_url": "Ollama API URL",
    "ollama_timeout": "Ollama timeout",
    "azure_cs_endpoint": "Azure Content Safety endpoint",
}
