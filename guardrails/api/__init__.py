"""The JSON API. Each module has one blueprint."""

from guardrails.api import (
    analytics,
    analyze,
    benchmark,
    logs,
    models,
    scans,
    settings,
    system,
    triggers,
)

BLUEPRINTS = tuple(
    module.bp
    for module in (
        system, settings, models, analyze, logs, triggers, analytics, scans, benchmark
    )
)
