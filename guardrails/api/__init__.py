"""The JSON API. Each module has one blueprint."""

from guardrails.api import (
    analytics,
    analyze,
    benchmark,
    logs,
    models,
    providers,
    runs,
    scans,
    settings,
    system,
    triggers,
)

BLUEPRINTS = tuple(
    module.bp
    for module in (
        system, settings, providers, models, analyze, runs, logs, triggers, analytics, scans, benchmark
    )
)
