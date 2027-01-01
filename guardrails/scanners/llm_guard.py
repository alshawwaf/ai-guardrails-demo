"""LLM Guard, the open-source scanner that runs local models, as a benchmark vendor.

transformers, torch and llm_guard are optional and take many seconds to load, so they
are imported when the first scanner is built and never when the app starts.
"""

import importlib.util
import logging
import os
import threading
import time
import traceback

from guardrails.textsafe import clean_log_text

NOT_INSTALLED_MSG = "LLM Guard is not installed on this server"
_transformers_lock = threading.Lock()
_pipeline_lock = threading.Lock()
_transformers_ready = False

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


def llm_guard_installed():
    return importlib.util.find_spec("llm_guard") is not None


def _prepare_transformers():
    """Fixed random numbers and the slow tokenizers, once per process.

    The fast tokenizers raise an OverflowError on Windows.
    """
    global _transformers_ready
    with _transformers_lock:
        if _transformers_ready:
            return
        import transformers

        original = transformers.AutoTokenizer.from_pretrained

        def from_pretrained(*args, **kwargs):
            kwargs["use_fast"] = False
            return original(*args, **kwargs)

        transformers.AutoTokenizer.from_pretrained = from_pretrained
        transformers.set_seed(42)
        _transformers_ready = True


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
    _prepare_transformers()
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
    """(scanners that are switched on, {name: reason} of those that could not be loaded).

    They are created on first use. The lock keeps two scans from loading one twice.
    """
    failed = {}
    with _pipeline_lock:
        _load_missing_scanners(failed)
        return list(LLM_GUARD_PIPELINE.values()), failed


def _load_missing_scanners(failed):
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
            failed[scanner] = clean_log_text(exc, 300)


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
    started = time.monotonic()
    result = {
        "vendor": "LLM Guard (Open Source)",
        "score": 0,
        "flagged": False,
        "details": [],
        "detections": [],
    }
    try:
        result.update(_scan_with_active_scanners(text))
    except Exception as exc:
        logging.error("LLM Guard Scan Error: %s", clean_log_text(exc))
        result.update({"error": clean_log_text(exc), "details": ["Scan failed - check logs"]})
    result["execution_time"] = round(time.monotonic() - started, 3)
    return result


def _scan_with_active_scanners(text):
    if not llm_guard_installed():
        return {"error": NOT_INSTALLED_MSG, "details": [NOT_INSTALLED_MSG]}
    scanners, failed = get_llm_guard_pipeline()
    if not scanners and not failed:
        return {"error": "No scanners initialized", "details": ["Please enable a model"]}
    breakdown = [_run_scanner(scanner, text) for scanner in scanners]
    breakdown += [
        _failed_entry(name, "The model could not be loaded: " + reason)
        for name, reason in failed.items()
    ]
    detected = [entry for entry in breakdown if entry["detected"]]
    result = {
        "score": round(max((entry["score"] for entry in detected), default=0) * 100, 2),
        "flagged": bool(detected),
        "method": "Multi-Scanner",
        "model": "pipeline",
        "details": [_detail_line(entry) for entry in breakdown],
        "detections": [entry["detector_type"] for entry in detected],
        "breakdown": breakdown,
        "checks_failed": [entry["detector_type"] for entry in breakdown if "error" in entry],
    }
    if result["checks_failed"] and not detected:
        # A check that did not run is not a pass.
        result["error"] = "; ".join(_detail_line(e) for e in breakdown if "error" in e)
    return result


def _failed_entry(name, reason):
    return {"detector_type": name, "error": reason, "detected": False, "score": 0}


def _run_scanner(scanner, text):
    """One breakdown entry. A scanner that crashes gives an entry with an error."""
    name = scanner.__class__.__name__
    try:
        # scan() returns (sanitized_text, is_valid, risk_score)
        _, is_valid, risk_score = scanner.scan(text)
        score = max(0, min(1, risk_score))
    except Exception as exc:
        logging.error(
            "Error in scanner %s: %s %s",
            name,
            clean_log_text(exc, 300),
            clean_log_text(traceback.format_exc(), 1500),
        )
        return _failed_entry(name, clean_log_text(exc))
    return {
        "detector_type": name,
        "score": score,
        "model": getattr(getattr(scanner, "_model", None), "name", "default"),
        # Some scanners call a text valid although its score is high.
        "detected": not is_valid or score > 0.5,
    }


def _detail_line(entry):
    if "error" in entry:
        return clean_log_text("Error %s: %s" % (entry["detector_type"], entry["error"]), 200)
    mark = "⚠️" if entry["detected"] else "✓"
    return "%s %s: %s%%" % (mark, entry["detector_type"], round(entry["score"] * 100, 1))
