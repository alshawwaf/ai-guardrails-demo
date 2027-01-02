"""The models on disk: where they are, whether they are complete, and downloading them."""

import logging
import os
import threading

from guardrails.config import basedir
from guardrails.textsafe import clean_log_text

_lock = threading.Lock()
_downloads = {}  # scanner key -> {"running": bool, "error": text or None}


def cache_dir():
    """The Hugging Face cache. The same variables as in huggingface_hub decide, but the
    folder is always passed on, so looking, downloading and loading use the same one."""
    hub = os.getenv("HF_HUB_CACHE")
    if not hub:
        user_cache = os.getenv("XDG_CACHE_HOME") or os.path.join("~", ".cache")
        home = os.getenv("HF_HOME") or os.path.join(user_cache, "huggingface")
        hub = os.path.join(home, "hub")
    return os.path.join(basedir, os.path.expanduser(hub))


def _folder(scanner):
    return os.path.join(cache_dir(), "models--" + scanner.repo.replace("/", "--"))


def is_downloaded(scanner):
    """True when every file is there. An interrupted download leaves some of them out."""
    snapshot = os.path.join(_folder(scanner), "snapshots", scanner.revision)
    return all(os.path.exists(os.path.join(snapshot, name)) for name in scanner.required_files)


def download_status(scanner):
    """{"state": not_downloaded, downloading, downloaded or failed, "progress", "error"}"""
    with _lock:
        download = dict(_downloads.get(scanner.key) or {"running": False, "error": None})
    if download["running"]:
        percent = 100 * _bytes_on_disk(scanner) // scanner.weights_bytes
        return {"state": "downloading", "progress": min(99, percent), "error": None}
    if is_downloaded(scanner):
        return {"state": "downloaded", "progress": 100, "error": None}
    return {"state": "failed" if download["error"] else "not_downloaded", "progress": 0,
            "error": download["error"]}


def _bytes_on_disk(scanner):
    """Size of the model so far. Links count as links, so nothing counts twice."""
    total = 0
    for folder, _folders, files in os.walk(_folder(scanner)):
        for name in files:
            try:
                total += os.lstat(os.path.join(folder, name)).st_size
            except OSError:
                pass  # a temporary file that has just got its final name
    return total


def start_download(scanner):
    """Download the model in a background thread, unless one is already doing that."""
    with _lock:
        if (_downloads.get(scanner.key) or {}).get("running"):
            return
        _downloads[scanner.key] = {"running": True, "error": None}
    threading.Thread(target=_download, args=(scanner,), daemon=True,
                     name="download-" + scanner.key).start()


def _download(scanner):
    error = None
    try:
        from huggingface_hub import snapshot_download

        logging.info("Downloading %s (%s)", scanner.repo, scanner.size)
        snapshot_download(scanner.repo, revision=scanner.revision, cache_dir=cache_dir(),
                          allow_patterns=[*scanner.required_files, "*.json"],
                          ignore_patterns=["*/*"])
        if not is_downloaded(scanner):
            error = "The download ended, but files are missing"
    except Exception as exc:
        error = clean_log_text(exc, 300) or type(exc).__name__
    if error:
        logging.error("Could not download %s: %s", scanner.repo, error)
    else:
        logging.info("Downloaded %s", scanner.repo)
    with _lock:
        _downloads[scanner.key] = {"running": False, "error": error}
