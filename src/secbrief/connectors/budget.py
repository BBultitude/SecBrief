"""Sliding-window request budgets shared by all requests to one upstream source."""

import time
from collections import deque
from collections.abc import Callable


class Budget:
    """Allow at most `max_requests` per `window_seconds`."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._clock = clock
        self._stamps: deque[float] = deque()

    def _prune(self, now: float) -> None:
        while self._stamps and now - self._stamps[0] >= self.window_seconds:
            self._stamps.popleft()

    def try_acquire(self) -> bool:
        now = self._clock()
        self._prune(now)
        if len(self._stamps) >= self.max_requests:
            return False
        self._stamps.append(now)
        return True

    def retry_after(self) -> float:
        """Seconds until a slot frees up (0 if one is free now)."""
        now = self._clock()
        self._prune(now)
        if len(self._stamps) < self.max_requests:
            return 0.0
        return self._stamps[0] + self.window_seconds - now

    def idle(self) -> bool:
        self._prune(self._clock())
        return not self._stamps


def nvd_budget(api_key: str | None, clock: Callable[[], float] = time.monotonic) -> Budget:
    """NVD published limits: 5 requests/30 s without a key, 50 requests/30 s with one."""
    return Budget(50 if api_key else 5, 30, clock)
