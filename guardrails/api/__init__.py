"""The JSON API. Each module has one blueprint."""

from guardrails.api import (
    agent,
    analytics,
    analyze,
    batches,
    benchmark,
    logs,
    models,
    providers,
    readiness,
    runs,
    samples,
    scans,
    scenarios,
    settings,
    system,
    triggers,
)

BLUEPRINTS = tuple(
    module.bp
    for module in (
        system, settings, readiness, providers, models, scenarios, triggers, samples, analyze,
        batches, agent, runs, logs, analytics, scans, benchmark
    )
)
