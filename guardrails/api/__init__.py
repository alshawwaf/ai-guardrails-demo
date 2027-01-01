"""The JSON API. Each module has one blueprint."""

from guardrails.api import (
    analytics,
    analyze,
    batches,
    benchmark,
    logs,
    models,
    providers,
    runs,
    scans,
    scenarios,
    settings,
    system,
    triggers,
)

BLUEPRINTS = tuple(
    module.bp
    for module in (
        system, settings, providers, models, scenarios, triggers, analyze,
        batches, runs, logs, analytics, scans, benchmark
    )
)
