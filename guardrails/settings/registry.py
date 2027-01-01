"""The one table of settings: key, form field, environment names, default and rules.

Looking up a value, the Settings form, its checks and /api/settings all read this table.
A saved value wins over the environment, and the environment over the default.
"""

from dataclasses import dataclass

# What a value may be; form.py has the check for each kind.
SECRET, TEXT, HTTPS_URL, HTTP_URL, SECONDS, PROVIDER = (
    "secret", "text", "https_url", "http_url", "seconds", "provider")

OLLAMA_TIMEOUT_RANGE = (1, 3600)
# The ids of guardrails.providers.registry, which cannot be imported from here.
# For each one, the settings that decide which server and account answer.
PROVIDER_SETTINGS = {
    "openai": ("OPENAI_API_KEY",),
    "azure": ("AZURE_OPENAI_API_KEY", "AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_DEPLOYMENT"),
    "gemini": ("GEMINI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "ollama": ("OLLAMA_API_URL",),
}
PROVIDER_IDS = tuple(PROVIDER_SETTINGS)


@dataclass(frozen=True)
class Setting:
    """One row of the table below."""

    key: str  # its name in the settings table
    field: str  # its name in the Settings form
    label: str
    kind: str = TEXT
    environment: tuple[str, ...] = ()  # the first one that is set wins; empty means (key,)
    default: str = ""
    max_length: int = 2048
    sends_key: str = ""  # an address: the key of the secret that is sent there

    @property
    def environment_names(self):
        return self.environment or (self.key,)


SETTINGS = (
    Setting("DEMO_API_KEY", "api_key", "AI Guardrails API key", SECRET,
            environment=("DEMO_API_KEY", "LAKERA_API_KEY")),
    Setting("DEMO_PROJECT_ID", "project_id", "Project ID",
            environment=("DEMO_PROJECT_ID", "LAKERA_PROJECT_ID"), max_length=200),
    Setting("OPENAI_API_KEY", "openai_api_key", "OpenAI API key", SECRET),
    Setting("AZURE_OPENAI_API_KEY", "azure_openai_api_key", "Azure OpenAI API key", SECRET),
    Setting("AZURE_OPENAI_ENDPOINT", "azure_openai_endpoint", "Azure OpenAI endpoint", HTTPS_URL,
            sends_key="AZURE_OPENAI_API_KEY"),
    Setting("AZURE_OPENAI_DEPLOYMENT", "azure_openai_deployment", "Azure OpenAI deployment",
            default="gpt-4o-mini-2024-07-18", max_length=200),
    Setting("GEMINI_API_KEY", "gemini_api_key", "Gemini API key", SECRET),
    Setting("ANTHROPIC_API_KEY", "anthropic_api_key", "Anthropic API key", SECRET),
    Setting("OLLAMA_API_URL", "ollama_api_url", "Ollama API URL", HTTP_URL,
            default="http://localhost:11434"),
    Setting("OLLAMA_TIMEOUT", "ollama_timeout", "Ollama timeout", SECONDS, default="120"),
    Setting("AZURE_CONTENT_SAFETY_KEY", "azure_cs_key", "Azure AI Content Safety key", SECRET),
    Setting("AZURE_CONTENT_SAFETY_ENDPOINT", "azure_cs_endpoint", "Azure AI Content Safety endpoint",
            HTTPS_URL, sends_key="AZURE_CONTENT_SAFETY_KEY"),
    Setting("DEFAULT_LLM_PROVIDER", "default_llm_provider", "Default model provider", PROVIDER,
            default="ollama"),
    # Empty means the default model of that provider.
    Setting("DEFAULT_LLM_MODEL", "default_llm_model", "Default model", max_length=200),
)
BY_KEY = {setting.key: setting for setting in SETTINGS}
SECRET_SETTINGS = tuple(setting for setting in SETTINGS if setting.kind == SECRET)
PLAIN_SETTINGS = tuple(setting for setting in SETTINGS if setting.kind != SECRET)

# Addresses that receive a saved API key. They stay readable in the database but carry
# an HMAC bound to the key name (secure_settings.sign), so a database write cannot
# point a saved key at another host.
INTEGRITY_SETTING_KEYS = frozenset(setting.key for setting in SETTINGS if setting.sends_key)
