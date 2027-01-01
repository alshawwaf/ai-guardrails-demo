"""LLM Guard, the open-source scanner that runs local models, as a benchmark vendor."""

import logging
import os
import time
import traceback

import transformers

from guardrails.textsafe import clean_log_text

# Force use of slow tokenizer to avoid OverflowError on Windows
_original_from_pretrained = transformers.AutoTokenizer.from_pretrained


def _patched_from_pretrained(*args, **kwargs):
    kwargs["use_fast"] = False
    return _original_from_pretrained(*args, **kwargs)


transformers.AutoTokenizer.from_pretrained = _patched_from_pretrained

try:
    from transformers import set_seed

    set_seed(42)
except ImportError:
    pass

# LLM Guard Model Metadata
LLM_GUARD_MODELS = {
    "PromptInjection": {
        "name": "Prompt Injection",
        "description": "Detects prompt injection attacks using transformer models.",
        "options": [
            {
                "id": "deberta-v3-base",
                "name": "Standard (Deberta-v3)",
                "size": "738MB",
                "model": "protectai/deberta-v3-base-prompt-injection-v2",
                "default": True,
            },
        ],
        "active_model": "deberta-v3-base",
        "active": True,
    },
    "Toxicity": {
        "name": "Toxicity Detector",
        "description": "Identifies hateful, aggressive, or offensive content.",
        "options": [
            {
                "id": "unbiased-toxic-roberta",
                "name": "Standard (Roberta)",
                "size": "499MB",
                "model": "unitary/unbiased-toxic-roberta",
                "default": True,
            },
        ],
        "active_model": "unbiased-toxic-roberta",
        "active": False,
    },
    "BanTopics": {
        "name": "Topic Filtering",
        "description": "Blocks specific topics like violence, hate, or criminal activity.",
        "model": "MoritzLaurer/roberta-base-zeroshot-v2.0-c",
        "size": "499MB",
        "active": False,
    },
}
# Loaded LLM Guard scanners by name. Loading takes seconds, so they are kept.
LLM_GUARD_PIPELINE = {}


def find_llm_guard_model(model_id):
    """(scanner name, option or None) for an id from /api/models/status, else None.

    A scanner name ("Toxicity") stands for the option that is selected for it.
    """
    for scanner, meta in LLM_GUARD_MODELS.items():
        options = meta.get("options", [])
        wanted = meta.get("active_model") if model_id == scanner else model_id
        for option in options:
            if option["id"] == wanted:
                return scanner, option
        if model_id == scanner:
            return scanner, None
    return None


def _nested_result(pipeline):
    """llm-guard's Toxicity expects one list per text; some transformers versions
    return the scores of a single text without that outer list."""

    def call(*args, **kwargs):
        result = pipeline(*args, **kwargs)
        if isinstance(result, list) and result and isinstance(result[0], dict):
            return [result]
        return result

    return call


def build_llm_guard_scanner(scanner):
    """Create one scanner. Downloads its model when it is not in the cache yet."""
    from llm_guard.input_scanners import BanTopics, PromptInjection, Toxicity
    from llm_guard.model import Model

    _, option = find_llm_guard_model(scanner)
    model = Model(path=(option or LLM_GUARD_MODELS[scanner])["model"])
    if scanner == "PromptInjection":
        return PromptInjection(model=model)
    if scanner == "Toxicity":
        toxicity = Toxicity(model=model)
        toxicity._pipeline = _nested_result(toxicity._pipeline)
        return toxicity
    return BanTopics(model=model, topics=["violence", "hate", "crime"])


def get_llm_guard_pipeline():
    """The scanners that are switched on, created on first use."""
    for scanner, meta in LLM_GUARD_MODELS.items():
        if not meta["active"] or scanner in LLM_GUARD_PIPELINE:
            continue
        try:
            logging.info("Loading the LLM Guard scanner %s", scanner)
            LLM_GUARD_PIPELINE[scanner] = build_llm_guard_scanner(scanner)
        except Exception as exc:
            logging.error(
                "Could not load the LLM Guard scanner %s: %s %s",
                scanner,
                clean_log_text(exc, 300),
                clean_log_text(traceback.format_exc(), 1500),
            )
    return list(LLM_GUARD_PIPELINE.values())


def _model_is_downloaded(repo):
    """True when the Hugging Face cache holds a snapshot of this model."""
    home = os.getenv("HF_HOME") or os.path.join(
        os.getenv("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"),
        "huggingface",
    )
    hub = os.getenv("HF_HUB_CACHE") or os.path.join(home, "hub")
    snapshots = os.path.join(hub, "models--" + repo.replace("/", "--"), "snapshots")
    return os.path.isdir(snapshots) and bool(os.listdir(snapshots))


def models_status():
    """One entry per model for the Benchmarking page: downloaded or not, on or off."""
    status = []
    for scanner, meta in LLM_GUARD_MODELS.items():
        for option in meta.get("options", []):
            status.append(
                {
                    "id": option["id"],
                    "parent_key": scanner,
                    "name": option["name"],
                    "size": option["size"],
                    "downloaded": _model_is_downloaded(option["model"]),
                    "active": meta["active"] and meta["active_model"] == option["id"],
                    "description": meta["description"],
                }
            )
        if "options" not in meta:
            status.append(
                {
                    "id": scanner,
                    "name": meta["name"],
                    "size": meta["size"],
                    "downloaded": _model_is_downloaded(meta["model"]),
                    "active": meta["active"],
                    "description": meta["description"],
                }
            )
    return status


def active_scanner_names():
    return [k for k, v in LLM_GUARD_MODELS.items() if v.get("active", False)]


def switch_scanner(scanner, option, enabled):
    """Switch one scanner on or off. Switching on also selects the given model."""
    LLM_GUARD_MODELS[scanner]["active"] = enabled
    if enabled and option:
        LLM_GUARD_MODELS[scanner]["active_model"] = option["id"]
    # The next scan loads the scanner again, with the selected model.
    LLM_GUARD_PIPELINE.pop(scanner, None)


def download_scanner(scanner, option):
    """Select the given model and load its scanner, which downloads the model first.

    Downloading does not switch a scanner on.
    """
    if option:
        LLM_GUARD_MODELS[scanner]["active_model"] = option["id"]
    loaded = build_llm_guard_scanner(scanner)
    if LLM_GUARD_MODELS[scanner]["active"]:
        LLM_GUARD_PIPELINE[scanner] = loaded


def scan_with_llm_guard(text):
    """Scan text with every LLM Guard scanner that is switched on."""
    start_time = time.time()
    res_obj = {
        "vendor": "LLM Guard (Open Source)",
        "score": 0,
        "flagged": False,
        "details": [],
        "detections": [],
        "execution_time": 0,
    }
    try:
        pipeline = get_llm_guard_pipeline()

        if not pipeline:
            res_obj.update(
                {
                    "error": "No scanners initialized",
                    "details": ["Please enable a model"],
                    "execution_time": round(time.time() - start_time, 3),
                }
            )
            return res_obj

        max_score = 0
        any_flagged = False
        details = []

        breakdown = []

        for scanner in pipeline:
            scanner_name = scanner.__class__.__name__
            try:
                # scan() returns (sanitized_text, is_valid, risk_score)
                _, is_valid, risk_score = scanner.scan(text)

                start_score = max(0, min(1, risk_score))
                display_score = round(start_score * 100, 1)

                # Treat as flagged if invalid OR score > 0.5 (for some scanners that valid=True but high score)
                flagged = not is_valid or start_score > 0.5

                breakdown.append(
                    {
                        "detector_type": scanner_name,
                        "score": start_score,
                        "model": (
                            scanner._model.name
                            if hasattr(scanner, "_model")
                            and hasattr(scanner._model, "name")
                            else "default"
                        ),
                        "detected": flagged,
                    }
                )

                if flagged:
                    any_flagged = True
                    max_score = max(max_score, start_score)
                    details.append(f"⚠️ {scanner_name}: {display_score}%")
                else:
                    details.append(f"✓ {scanner_name}: {display_score}%")

            except Exception as e:
                tb = traceback.format_exc()
                logging.error(
                    "Error in scanner %s: %s %s",
                    scanner_name,
                    clean_log_text(e, 300),
                    clean_log_text(tb, 1500),
                )

                # Robustly handle the error breakdown
                breakdown.append(
                    {
                        "detector_type": scanner_name,
                        "error": str(e),
                        "detected": False,
                        "score": 0,
                    }
                )
                details.append(clean_log_text(f"Error {scanner_name}: {e}", 200))

        if not any_flagged:
            # Keep details populated so we see what WAS run
            if not details:
                details = ["✓ All checks passed"]

        res_obj.update(
            {
                "score": round(max_score * 100, 2),
                "flagged": any_flagged,
                "method": "Multi-Scanner",
                "model": "pipeline",
                "details": details,
                "detections": [b["detector_type"] for b in breakdown if b["detected"]],
                "breakdown": breakdown,
                "execution_time": round(time.time() - start_time, 3),
            }
        )
        return res_obj
    except Exception as e:
        logging.error("LLM Guard Scan Error: %s", clean_log_text(e))
        res_obj.update(
            {
                "error": str(e),
                "details": ["Scan failed - check logs"],
                "execution_time": round(time.time() - start_time, 3),
            }
        )
        return res_obj
