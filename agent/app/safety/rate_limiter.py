"""Token-bucket rate limiter and rolling target health monitor."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable


class HealthState(str, Enum):
    """Target health state governing agent pacing."""

    HEALTHY = "HEALTHY"
    SLOW_DOWN = "SLOW_DOWN"
    STOP = "STOP"


class TargetUnhealthyError(RuntimeError):
    """Raised when HealthMonitor trips the circuit breaker (STOP)."""


@dataclass
class _RequestSample:
    status_code: int
    latency_ms: float
    is_error: bool


class HealthMonitor:
    """Tracks rolling latency and error rate to auto-throttle or trip circuit breaker."""

    def __init__(
        self,
        window_size: int = 20,
        latency_threshold_ms: float = 1500.0,
        slow_down_error_rate: float = 0.25,
        stop_error_rate: float = 0.60,
        min_samples_for_trip: int = 5,
        consecutive_error_limit: int = 5,
    ) -> None:
        self.window_size = max(1, window_size)
        self.latency_threshold_ms = latency_threshold_ms
        self.slow_down_error_rate = slow_down_error_rate
        self.stop_error_rate = stop_error_rate
        self.min_samples_for_trip = min_samples_for_trip
        self.consecutive_error_limit = consecutive_error_limit

        self._samples: deque[_RequestSample] = deque(maxlen=self.window_size)
        self._consecutive_errors = 0
        self._state = HealthState.HEALTHY
        self._last_reason = "Nominal"

    @property
    def state(self) -> HealthState:
        return self._state

    @property
    def last_reason(self) -> str:
        return self._last_reason

    @property
    def rate_multiplier(self) -> float:
        if self._state == HealthState.SLOW_DOWN:
            return 0.5
        if self._state == HealthState.STOP:
            return 0.0
        return 1.0

    def check_allowed(self) -> None:
        """Raise TargetUnhealthyError if circuit breaker is open."""
        if self._state == HealthState.STOP:
            raise TargetUnhealthyError(f"Circuit breaker open: {self._last_reason}")

    def record(
        self,
        status_code: int,
        latency_ms: float,
        transport_error: bool = False,
    ) -> HealthState:
        """Record a completed request outcome and recompute health state."""
        is_error = transport_error or status_code == 429 or status_code >= 500
        self._samples.append(
            _RequestSample(status_code=status_code, latency_ms=latency_ms, is_error=is_error)
        )

        if is_error:
            self._consecutive_errors += 1
        else:
            self._consecutive_errors = 0

        if self._consecutive_errors >= self.consecutive_error_limit:
            self._state = HealthState.STOP
            self._last_reason = (
                f"{self._consecutive_errors} consecutive 429/5xx/transport errors"
            )
            return self._state

        total = len(self._samples)
        error_rate = sum(1 for s in self._samples if s.is_error) / total
        avg_latency = sum(s.latency_ms for s in self._samples) / total

        if total >= self.min_samples_for_trip and error_rate >= self.stop_error_rate:
            self._state = HealthState.STOP
            self._last_reason = f"Sustained error rate {error_rate:.0%} >= {self.stop_error_rate:.0%}"
        elif (
            (total >= 3 and error_rate >= self.slow_down_error_rate)
            or avg_latency >= self.latency_threshold_ms
            or status_code == 429
        ):
            self._state = HealthState.SLOW_DOWN
            self._last_reason = (
                f"Degraded target (error_rate={error_rate:.0%}, avg_latency={avg_latency:.1f}ms)"
            )
        else:
            self._state = HealthState.HEALTHY
            self._last_reason = "Nominal"

        return self._state

    def metrics(self) -> dict[str, float | int | str]:
        """Return a snapshot of current health metrics."""
        total = len(self._samples)
        if total == 0:
            return {
                "state": self._state.value,
                "samples": 0,
                "error_rate": 0.0,
                "avg_latency_ms": 0.0,
                "rate_multiplier": self.rate_multiplier,
                "reason": self._last_reason,
            }
        error_rate = sum(1 for s in self._samples if s.is_error) / total
        avg_latency = sum(s.latency_ms for s in self._samples) / total
        return {
            "state": self._state.value,
            "samples": total,
            "error_rate": round(error_rate, 3),
            "avg_latency_ms": round(avg_latency, 2),
            "rate_multiplier": self.rate_multiplier,
            "reason": self._last_reason,
        }

    def reset(self) -> None:
        """Reset monitor state to HEALTHY."""
        self._samples.clear()
        self._consecutive_errors = 0
        self._state = HealthState.HEALTHY
        self._last_reason = "Reset"


@dataclass
class RateLimiter:
    """Async token-bucket rate limiter supporting dynamic throttling."""

    max_rps: float = 10.0
    burst: float | None = None
    clock: Callable[[], float] = field(default=time.monotonic)

    def __post_init__(self) -> None:
        if self.max_rps <= 0:
            raise ValueError("max_rps must be positive")
        self._capacity = float(self.burst if self.burst is not None else max(1.0, self.max_rps))
        self._tokens = self._capacity
        self._last_refill = self.clock()
        self._lock = asyncio.Lock()

    async def acquire(self, multiplier: float = 1.0) -> float:
        """Wait until one token is available; returns wait duration in seconds."""
        effective_rps = max(0.1, self.max_rps * max(0.05, multiplier))
        waited = 0.0

        while True:
            async with self._lock:
                now = self.clock()
                elapsed = max(0.0, now - self._last_refill)
                self._tokens = min(self._capacity, self._tokens + elapsed * effective_rps)
                self._last_refill = now

                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return waited

                deficit = 1.0 - self._tokens
                sleep_for = deficit / effective_rps

            await asyncio.sleep(sleep_for)
            waited += sleep_for
