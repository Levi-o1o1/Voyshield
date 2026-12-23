"""Tier 0 and Tier 2 security executors (all traffic via SafeHttpClient)."""

from .access_control import AccessControlExecutor
from .auth_session import AuthSessionExecutor
from .base import ExecutorBase, make_hit
from .business_logic import BusinessLogicExecutor
from .data_exposure import DataExposureExecutor
from .injection_ssrf import InjectionSsrfExecutor
from .zap_adapter import NucleiTemplateAdapter, ZapScannerAdapter

TIER0_EXECUTORS = {
    "access_control": AccessControlExecutor,
    "auth_session": AuthSessionExecutor,
    "data_exposure": DataExposureExecutor,
    "injection_ssrf": InjectionSsrfExecutor,
    "zap_adapter": ZapScannerAdapter,
    "nuclei_adapter": NucleiTemplateAdapter,
}

__all__ = [
    "AccessControlExecutor",
    "AuthSessionExecutor",
    "BusinessLogicExecutor",
    "DataExposureExecutor",
    "ExecutorBase",
    "InjectionSsrfExecutor",
    "NucleiTemplateAdapter",
    "TIER0_EXECUTORS",
    "ZapScannerAdapter",
    "make_hit",
]
