"""Tier 0 and Tier 2 security executors (all traffic via SafeHttpClient)."""

from .access_control import AccessControlExecutor
from .auth_session import AuthSessionExecutor
from .base import ExecutorBase, make_hit
from .business_logic import BusinessLogicExecutor
from .data_exposure import DataExposureExecutor
from .injection_ssrf import InjectionSsrfExecutor

TIER0_EXECUTORS = {
    "access_control": AccessControlExecutor,
    "auth_session": AuthSessionExecutor,
    "data_exposure": DataExposureExecutor,
    "injection_ssrf": InjectionSsrfExecutor,
}

__all__ = [
    "AccessControlExecutor",
    "AuthSessionExecutor",
    "BusinessLogicExecutor",
    "DataExposureExecutor",
    "ExecutorBase",
    "InjectionSsrfExecutor",
    "TIER0_EXECUTORS",
    "make_hit",
]
