"""One input for several vendors at the same time, in one request."""

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

from guardrails.scanners.registry import VENDORS
from guardrails.scanners.result import empty_result, failed
from guardrails.textsafe import clean_log_text


def compare_vendors(messages, vendor_ids):
    """One result per vendor, in the order of ``vendor_ids``."""
    # Read here: the scans run in threads, which cannot read the settings.
    configs = {vendor_id: VENDORS[vendor_id].read_config() for vendor_id in vendor_ids}
    executor = ThreadPoolExecutor(max_workers=len(VENDORS))
    started = time.perf_counter()
    try:
        futures = {vendor_id: executor.submit(safe_scan, VENDORS[vendor_id], messages, config)
                   for vendor_id, config in configs.items()}
        return [_result_of(VENDORS[vendor_id], future, started)
                for vendor_id, future in futures.items()]
    finally:
        # Do not wait for a scan that took too long: its result is not used any more.
        executor.shutdown(wait=False, cancel_futures=True)


def safe_scan(vendor, messages, config, tools=()):
    """The result of a vendor, also when its code crashes."""
    started = time.perf_counter()
    try:
        return vendor.scan(messages, config, tools)
    except Exception as exc:
        error = clean_log_text("%s: %s" % (type(exc).__name__, exc))
        logging.error("The scan of %s failed: %s", vendor.NAME, error)
        return failed(empty_result(vendor.ID, vendor.NAME), started, error)


def _result_of(vendor, future, started):
    limit = vendor.TIMEOUT_SECONDS
    try:
        return future.result(timeout=max(0, started + limit - time.perf_counter()))
    except FutureTimeout:
        logging.error("%s gave no answer within %d seconds", vendor.NAME, limit)
        return failed(empty_result(vendor.ID, vendor.NAME), started,
                      "No answer within %d seconds" % limit)
