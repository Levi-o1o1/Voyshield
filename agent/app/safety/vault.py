"""Credential vault that keeps raw secrets and JWTs isolated from LLMs and logs."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .http_client import SafeHttpClient


@dataclass(frozen=True)
class CredentialProfile:
    """Public metadata for a vaulted credential (never includes password or JWT)."""

    handle: str
    agency_id: str
    role: str
    username: str


@dataclass
class _VaultEntry:
    profile: CredentialProfile
    _password: str = field(repr=False)
    _token: str | None = field(default=None, repr=False)


class CredentialVault:
    """Loads test accounts and issues opaque token_handle IDs."""

    def __init__(self) -> None:
        self._entries: dict[str, _VaultEntry] = {}

    @classmethod
    def from_env(cls) -> "CredentialVault":
        """Load Agency A / Agency B / Platform Admin test credentials from env vars."""
        vault = cls()
        specs = [
            (
                "tok_agency_a_sub_agent",
                "agency_a",
                "sub_agent",
                os.getenv("AGENCY_A_SUBAGENT_USER", "subagent@agency-a.test"),
                os.getenv("AGENCY_A_SUBAGENT_PASS", "TestPassA1!"),
            ),
            (
                "tok_agency_a_admin",
                "agency_a",
                "agency_admin",
                os.getenv("AGENCY_A_ADMIN_USER", "admin@agency-a.test"),
                os.getenv("AGENCY_A_ADMIN_PASS", "TestAdminA1!"),
            ),
            (
                "tok_agency_b_agent",
                "agency_b",
                "sub_agent",
                os.getenv("AGENCY_B_AGENT_USER", "agent@agency-b.test"),
                os.getenv("AGENCY_B_AGENT_PASS", "TestPassB1!"),
            ),
            (
                "tok_agency_a_agent",
                "agency_a",
                "agent",
                os.getenv("AGENCY_A_AGENT_USER", "agent@agency-a.test"),
                os.getenv("AGENCY_A_AGENT_PASS", "TestAgentA1!"),
            ),
            (
                "tok_agency_a_auditor",
                "agency_a",
                "auditor",
                os.getenv("AGENCY_A_AUDITOR_USER", "auditor@agency-a.test"),
                os.getenv("AGENCY_A_AUDITOR_PASS", "TestAuditA1!"),
            ),
            (
                "tok_agency_b_sub_agent",
                "agency_b",
                "sub_agent",
                os.getenv("AGENCY_B_SUBAGENT_USER", "subagent@agency-b.test"),
                os.getenv("AGENCY_B_SUBAGENT_PASS", "TestSubB1!"),
            ),
            (
                "tok_agency_b_admin",
                "agency_b",
                "agency_admin",
                os.getenv("AGENCY_B_ADMIN_USER", "admin@agency-b.test"),
                os.getenv("AGENCY_B_ADMIN_PASS", "TestAdminB1!"),
            ),
            (
                "tok_agency_b_auditor",
                "agency_b",
                "auditor",
                os.getenv("AGENCY_B_AUDITOR_USER", "auditor@agency-b.test"),
                os.getenv("AGENCY_B_AUDITOR_PASS", "TestAuditB1!"),
            ),
        ]
        platform_user = os.getenv("PLATFORM_ADMIN_USER", "").strip()
        platform_pass = os.getenv("PLATFORM_ADMIN_PASS", "").strip()
        if platform_user and platform_pass:
            specs.append(
                (
                    "tok_platform_admin",
                    "platform",
                    "platform_admin",
                    platform_user,
                    platform_pass,
                )
            )

        for handle, agency_id, role, username, password in specs:
            if username and password:
                vault.register(
                    handle=handle,
                    agency_id=agency_id,
                    role=role,
                    username=username,
                    password=password,
                )
        return vault

    def register(
        self,
        *,
        handle: str,
        agency_id: str,
        role: str,
        username: str,
        password: str,
        token: str | None = None,
    ) -> CredentialProfile:
        """Register a credential profile under an opaque handle."""
        profile = CredentialProfile(
            handle=handle,
            agency_id=agency_id,
            role=role,
            username=username,
        )
        self._entries[handle] = _VaultEntry(
            profile=profile,
            _password=password,
            _token=token,
        )
        return profile

    def list_handles(self) -> list[CredentialProfile]:
        """Return public metadata for all registered handles (no secrets)."""
        return [entry.profile for entry in self._entries.values()]

    def get_profile(self, token_handle: str) -> CredentialProfile:
        """Return public metadata for a single handle."""
        if token_handle not in self._entries:
            raise KeyError(f"Unknown token_handle '{token_handle}'")
        return self._entries[token_handle].profile

    def set_token(self, token_handle: str, token: str) -> None:
        """Store an acquired JWT against an existing handle."""
        if token_handle not in self._entries:
            raise KeyError(f"Unknown token_handle '{token_handle}'")
        self._entries[token_handle]._token = token

    def get_auth_header(self, token_handle: str) -> dict[str, str]:
        """Return Authorization header for internal SafeHttpClient use only."""
        if token_handle not in self._entries:
            raise KeyError(f"Unknown token_handle '{token_handle}'")
        token = self._entries[token_handle]._token
        if not token:
            raise RuntimeError(f"Token not yet acquired for handle '{token_handle}'")
        return {"Authorization": f"Bearer {token}"}

    def get_login_credentials(self, token_handle: str) -> dict[str, str]:
        """Return username/password payload for login via SafeHttpClient."""
        if token_handle not in self._entries:
            raise KeyError(f"Unknown token_handle '{token_handle}'")
        entry = self._entries[token_handle]
        return {"email": entry.profile.username, "password": entry._password}

    async def acquire_token(
        self,
        client: "SafeHttpClient",
        token_handle: str,
        login_url: str,
        *,
        run_id: str = "vault",
        agent_name: str = "credential_vault",
    ) -> str:
        """Authenticate via SafeHttpClient and cache the JWT under token_handle."""
        creds = self.get_login_credentials(token_handle)
        resp = await client.post(
            login_url,
            json=creds,
            run_id=run_id,
            agent_name=agent_name,
            rule_id="vault_login",
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        token = data.get("access_token") or data.get("token")
        if not token:
            raise RuntimeError(f"Login response for '{token_handle}' did not contain a token")
        self.set_token(token_handle, str(token))
        return token_handle
