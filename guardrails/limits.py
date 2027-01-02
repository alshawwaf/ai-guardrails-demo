"""How often a visitor may call the routes that cost something.

The limits stop a runaway script, not a demo: "Run all" and a busy audience stay far
below them. The default limits for all other routes are high on purpose, because the app
may be embedded in a page that loads it again and again.
"""

from flask_limiter import Limiter

from guardrails.config import rate_limit_daily, rate_limit_hourly, rate_limit_storage
from guardrails.security.visitors import visitor_key

limiter = Limiter(
    key_func=visitor_key,
    default_limits=[f"{rate_limit_daily} per day", f"{rate_limit_hourly} per hour"],
    storage_uri=rate_limit_storage,
    # Without its Redis the app counts in memory, instead of answering with errors.
    in_memory_fallback_enabled=True,
)

# Wrong passwords. Right ones are not counted.
WRONG_PASSWORDS = "10 per minute"
# The same for everybody behind one proxy that the app was not told about.
WRONG_PASSWORDS_FROM_ONE_ADDRESS = "100 per minute"

MODEL_RUNS = "120 per minute"  # runs that ask a model or AI Guardrails once or twice
SCANS = "60 per minute"  # one text, one vendor
COMPARISONS = "30 per minute"  # several models or vendors in one request
JOB_STARTS = "20 per minute"  # work that goes on in the background
CONNECTION_TESTS = "30 per minute"
MODEL_LISTS = "60 per minute"  # may ask every provider
MODEL_DOWNLOADS = "10 per minute"
SETTINGS_SAVES = "30 per minute"
LOG_SEARCHES = "240 per minute"  # reads the whole table when a text is searched
EXPORTS = "20 per minute"
