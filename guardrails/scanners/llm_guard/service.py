"""Which LLM Guard scanners are on, and the ones that are loaded."""

import dataclasses
import importlib
import importlib.util
import json
import logging
import threading
import traceback

from guardrails.scanners.llm_guard.catalogue import BANNED_TOPICS, SCANNERS
from guardrails.scanners.llm_guard.store import cache_dir, is_downloaded
from guardrails.settings.store import get_setting, save_settings
from guardrails.textsafe import clean_log_text

ACTIVE_SETTING = "LLM_GUARD_SCANNERS"  # a JSON list of scanner keys in the settings table

_switch_lock = threading.Lock()
_load_lock = threading.Lock()
# Loading takes seconds and a lot of memory, so each scanner is loaded once and kept.
_loaded = {}
_loading = None  # key of the scanner that is being loaded at this moment


def is_installed():
    """True when the llm_guard package is there. Does not import it."""
    return importlib.util.find_spec("llm_guard") is not None


def active_scanners():
    """Keys of the scanners that are on. Kept in the database, so a restart keeps them."""
    saved = get_setting(ACTIVE_SETTING)
    try:
        chosen = json.loads(saved) if saved else None
    except ValueError:
        chosen = None
    if not isinstance(chosen, list):
        return [key for key, scanner in SCANNERS.items() if scanner.on_by_default]
    return [key for key in SCANNERS if key in chosen]


def switch_scanner(scanner, enabled):
    """Switch a scanner on or off. Returns the keys of those that are on."""
    with _switch_lock:
        active = set(active_scanners())
        active = active | {scanner.key} if enabled else active - {scanner.key}
        ordered = [key for key in SCANNERS if key in active]
        save_settings({ACTIVE_SETTING: json.dumps(ordered)})
    if not enabled:
        _loaded.pop(scanner.key, None)  # frees its memory
    return ordered


def is_loaded(scanner):
    """True when the model of this scanner is in memory."""
    return scanner.key in _loaded


def loading_now():
    """The scanner that is being loaded at this moment, or None."""
    return SCANNERS.get(_loading)


def load_scanners(keys):
    """({key: loaded scanner}, {key: reason of a failure}). Never downloads anything."""
    ready, problems = {}, {}
    # One at a time: two scans at once must not load the same model twice.
    with _load_lock:
        for key in keys:
            # Kept here as well: a scanner that is switched off now still finishes this scan.
            loaded = _loaded.get(key)
            if loaded is None:
                if not is_downloaded(SCANNERS[key]):
                    problems[key] = "The model is not downloaded yet"
                    continue
                try:
                    loaded = _loaded[key] = _load(key)
                except Exception as exc:
                    logging.error("Could not load the LLM Guard scanner %s: %s", key,
                                  clean_log_text(traceback.format_exc(), 1500))
                    problems[key] = "The model could not be loaded: " + clean_log_text(exc, 300)
                    continue
            ready[key] = loaded
    return ready, problems


def _load(key):
    global _loading
    logging.info("Loading the LLM Guard scanner %s", key)
    _loading = key
    try:
        return build_scanner(SCANNERS[key])
    finally:
        _loading = None


def build_scanner(scanner):
    """Load one scanner from the files on disk."""
    scanners = importlib.import_module("llm_guard.input_scanners")
    options = {"model": _model(scanner), "threshold": scanner.threshold}
    if scanner.key == "BanTopics":
        options["topics"] = list(BANNED_TOPICS)
    return getattr(scanners, scanner.key)(**options)


def _model(scanner):
    """LLM Guard's own settings for this model, such as cutting long texts, with the
    version and the folder of this app."""
    module, name = scanner.library_default.split(":")
    default = getattr(importlib.import_module("llm_guard.input_scanners." + module), name)
    files = {"cache_dir": cache_dir(), "local_files_only": True}
    return dataclasses.replace(
        default,
        path=scanner.repo,
        revision=scanner.revision,
        kwargs={**default.kwargs, **files},
        # The fast tokenizers raise an OverflowError on Windows.
        tokenizer_kwargs={**default.tokenizer_kwargs, **files, "use_fast": False},
    )
