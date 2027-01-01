"""Flask extensions, created without an app. create_app() connects each one to the app."""

from functools import wraps

from flasgger import Swagger
from flask import has_app_context
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy

from guardrails.config import rate_limit_daily, rate_limit_hourly, rate_limit_storage

db = SQLAlchemy()
login_manager = LoginManager()
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[f"{rate_limit_daily} per day", f"{rate_limit_hourly} per hour"],
    storage_uri=rate_limit_storage,
)

swagger_template = {
    "swagger": "2.0",
    "info": {
        "title": "AI Guardrails Demo API",
        "description": "API documentation for the AI Guardrails Demo application.",
        "version": "1.0.0",
    },
    "basePath": "/",
    "schemes": ["http", "https"],
}

swagger_config = {
    "headers": [],
    "specs": [
        {
            "endpoint": "apispec_1",
            "route": "/apispec_1.json",
            "rule_filter": lambda rule: True,
            "model_filter": lambda tag: True,
        }
    ],
    "static_url_path": "/flasgger_static",
    "swagger_ui": False,  # Disable default (Flasgger) UI
    "specs_route": "/apispec_1.json",  # Serve spec but not UI
}


def init_swagger(flask_app):
    """Describe the routes at /apispec_1.json. Call it before the routes are added."""
    Swagger(flask_app, template=swagger_template, config=swagger_config)


_bound_app = None


def bind_app(flask_app):
    """Name the app whose context needs_app_context() uses outside a request."""
    global _bound_app
    _bound_app = flask_app


def needs_app_context(function):
    """Run a function in an app context, also when a background thread calls it."""

    @wraps(function)
    def wrapper(*args, **kwargs):
        if has_app_context():
            return function(*args, **kwargs)
        with _bound_app.app_context():
            return function(*args, **kwargs)

    return wrapper
