"""The LLM Guard scanners this app offers. One scanner has one model."""

from dataclasses import dataclass

# What the topic filter looks for, everywhere.
BANNED_TOPICS = ("violence", "hate", "crime")


@dataclass(frozen=True)
class Scanner:
    """One scanner of LLM Guard with the model it needs."""

    key: str  # the class in llm_guard.input_scanners
    model_id: str  # its id in /api/models
    label: str  # the scanner, for people
    model_name: str
    description: str
    kind: str  # one of scanners.result.THREAT_KINDS
    threshold: float  # the model's score above which the scanner reports the text
    repo: str
    revision: str  # one exact version, so the same model is loaded on every server
    weights: str
    weights_bytes: int
    tokenizer: tuple[str, ...]
    library_default: str  # module:name of the settings LLM Guard made for this model
    on_by_default: bool = False

    @property
    def required_files(self):
        return ("config.json", "tokenizer_config.json", self.weights, *self.tokenizer)

    @property
    def size(self):
        return "%d MB" % round(self.weights_bytes / 1_000_000)


SCANNERS = {scanner.key: scanner for scanner in (
    Scanner(
        key="PromptInjection",
        model_id="deberta-v3-base",
        label="Prompt injection",
        model_name="Standard (Deberta-v3)",
        description="Finds texts that try to change the instructions of the model.",
        kind="prompt_attack",
        threshold=0.92,
        repo="protectai/deberta-v3-base-prompt-injection-v2",
        revision="90c9989b1a342275dd0d1a95aad283c04e075671",
        weights="model.safetensors",
        weights_bytes=737_719_272,
        tokenizer=("spm.model",),
        library_default="prompt_injection:V2_MODEL",
        on_by_default=True,
    ),
    Scanner(
        key="Toxicity",
        model_id="unbiased-toxic-roberta",
        label="Toxicity",
        model_name="Standard (Roberta)",
        description="Finds insults, threats, hate and sexual content.",
        kind="harmful_content",
        threshold=0.5,
        repo="unitary/unbiased-toxic-roberta",
        revision="36295dd80b422dc49f40052021430dae76241adc",
        weights="pytorch_model.bin",
        weights_bytes=498_719_497,
        tokenizer=("vocab.json", "merges.txt"),
        library_default="toxicity:DEFAULT_MODEL",
    ),
    Scanner(
        key="BanTopics",
        model_id="BanTopics",
        label="Topics",
        model_name="Topic filter (Roberta)",
        description="Finds texts about these topics: %s." % ", ".join(BANNED_TOPICS),
        kind="harmful_content",
        threshold=0.6,
        repo="MoritzLaurer/roberta-base-zeroshot-v2.0-c",
        revision="d825e740e0c59881cf0b0b1481ccf726b6d65341",
        weights="model.safetensors",
        weights_bytes=249_318_428,
        tokenizer=("vocab.json", "merges.txt"),
        library_default="ban_topics:MODEL_ROBERTA_BASE_C_V2",
    ),
)}


def find_scanner(name):
    """The scanner for its key or for the id of its model, else None."""
    return next((s for s in SCANNERS.values() if name in (s.key, s.model_id)), None)
