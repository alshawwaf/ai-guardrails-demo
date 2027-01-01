"""The models of several providers, read at the same time."""

from concurrent.futures import ThreadPoolExecutor

from flask import current_app

from guardrails.providers.base import ProviderError, forget_model_list
from guardrails.providers.registry import MODEL_PROVIDERS


def read_model_lists(providers, refresh=False):
    """{provider: {"state", "models", "error"}}. Waits for the slowest server.

    ``state`` is ready, failed or not_configured. Each call has its own short timeout,
    and answers are cached (see read_model_list), so this is slow at most once.
    """
    app = current_app._get_current_object()

    def read(provider):
        with app.app_context():
            if refresh:
                forget_model_list(provider)
            return _model_list(MODEL_PROVIDERS[provider])

    with ThreadPoolExecutor(max_workers=len(MODEL_PROVIDERS)) as pool:
        return dict(zip(providers, pool.map(read, providers), strict=True))


def _model_list(provider):
    known = list(provider.KNOWN_MODELS)
    if not provider.is_configured():
        return {"state": "not_configured", "models": known, "error": None}
    try:
        return {"state": "ready", "models": list(provider.list_models()), "error": None}
    except ProviderError as exc:
        return {"state": "failed", "models": known,
                "error": {"code": exc.code, "message": exc.message}}
