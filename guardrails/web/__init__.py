"""The HTML pages. Each module has one blueprint."""

from guardrails.web import auth, pages, settings

BLUEPRINTS = (pages.bp, auth.bp, settings.bp)
