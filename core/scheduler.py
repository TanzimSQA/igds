"""Background scan scheduler preventing duplicate simultaneous executions."""
from __future__ import annotations

import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Callable


class ScanScheduler:
    """Bounded worker pool with duplicate-key guard."""

    def __init__(self, max_workers: int = 2) -> None:
        self._executor = ThreadPoolExecutor(max_workers=max(1, max_workers), thread_name_prefix="igds-scan")
        self._lock = threading.Lock()
        self._in_flight: dict[str, Future[Any]] = {}

    def is_running(self, dedup_key: str) -> bool:
        with self._lock:
            fut = self._in_flight.get(dedup_key)
            return fut is not None and not fut.done()

    def submit(self, dedup_key: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Future[Any]:
        with self._lock:
            existing = self._in_flight.get(dedup_key)
            if existing is not None and not existing.done():
                raise RuntimeError(f"Scan already running for key: {dedup_key}")
            future = self._executor.submit(fn, *args, **kwargs)
            self._in_flight[dedup_key] = future

        def _cleanup(_: Future[Any]) -> None:
            with self._lock:
                self._in_flight.pop(dedup_key, None)

        future.add_done_callback(_cleanup)
        return future

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for f in self._in_flight.values() if not f.done())

    def shutdown(self, wait: bool = False) -> None:
        self._executor.shutdown(wait=wait)
