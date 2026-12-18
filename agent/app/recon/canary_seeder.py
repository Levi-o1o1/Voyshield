"""Deterministic cross-agency canary seeder using SafeHttpClient & CredentialVault."""

from __future__ import annotations

import uuid

from agent.app.graph.models import CanaryRecord
from agent.app.graph.store import KnowledgeGraphStore
from agent.app.safety.http_client import SafeHttpClient
from agent.app.safety.vault import CredentialVault


class CanarySeeder:
    """Seeds deterministic Agency A and Agency B booking/invoice canaries."""

    def __init__(self, vault: CredentialVault) -> None:
        self.vault = vault

    async def _ensure_token(
        self,
        client: SafeHttpClient,
        handle: str,
        target_url: str,
        *,
        run_id: str,
    ) -> None:
        try:
            self.vault.get_auth_header(handle)
        except RuntimeError:
            login_url = f"{target_url.rstrip('/')}/v3/auth/login"
            await self.vault.acquire_token(
                client,
                handle,
                login_url,
                run_id=run_id,
                agent_name="canary_seeder",
            )

    async def _seed_agency_booking(
        self,
        client: SafeHttpClient,
        target_url: str,
        handle: str,
        *,
        marker_prefix: str,
        passport_no: str,
        store: KnowledgeGraphStore,
        run_id: str,
    ) -> list[CanaryRecord]:
        base = target_url.rstrip("/")
        await self._ensure_token(client, handle, base, run_id=run_id)
        profile = self.vault.get_profile(handle)
        suffix = uuid.uuid4().hex[:6].upper()
        marker = f"{marker_prefix}-{suffix}"

        hold_resp = await client.request(
            "POST",
            f"{base}/v3/holds",
            json={"route": "DEL-BOM", "passengers": 1},
            token_handle=handle,
            run_id=run_id,
            agent_name="canary_seeder",
            rule_id="CANARY-HOLD",
        )
        hold_resp.raise_for_status()
        hold_id = hold_resp.json()["hold_id"]

        quote_resp = await client.request(
            "POST",
            f"{base}/v3/quotes",
            json={"hold_id": hold_id},
            token_handle=handle,
            run_id=run_id,
            agent_name="canary_seeder",
            rule_id="CANARY-QUOTE",
        )
        quote_resp.raise_for_status()
        quote_data = quote_resp.json()
        quote_id = quote_data["quote_id"]

        booking_resp = await client.request(
            "POST",
            f"{base}/v3/bookings",
            json={
                "hold_id": hold_id,
                "quote_id": quote_id,
                "passengers": 1,
                "passenger_name": marker,
                "passport_no": passport_no,
            },
            token_handle=handle,
            run_id=run_id,
            agent_name="canary_seeder",
            rule_id="CANARY-BOOK",
        )
        booking_resp.raise_for_status()
        booking_data = booking_resp.json()
        booking_id = str(booking_data["booking_id"])

        extra = {
            "canary_passport": passport_no,
            "canary_email": profile.username,
            "hold_id": hold_id,
            "quote_id": quote_id,
            "booking_id": booking_id,
            "invoice_id": booking_id,
        }

        booking_canary = store.upsert_canary(
            CanaryRecord(
                id=f"canary_{profile.agency_id}_booking_{booking_id}",
                agency_id=profile.agency_id,
                role=profile.role,
                resource_type="booking",
                resource_id=booking_id,
                canary_marker=marker,
                extra=extra,
            )
        )
        invoice_canary = store.upsert_canary(
            CanaryRecord(
                id=f"canary_{profile.agency_id}_invoice_{booking_id}",
                agency_id=profile.agency_id,
                role=profile.role,
                resource_type="invoice",
                resource_id=booking_id,
                canary_marker=marker,
                extra=extra,
            )
        )
        return [booking_canary, invoice_canary]

    async def seed_all(
        self,
        client: SafeHttpClient,
        target_url: str,
        store: KnowledgeGraphStore,
        *,
        run_id: str = "recon",
    ) -> list[CanaryRecord]:
        """Seed deterministic Agency B and Agency A canaries into the Knowledge Graph."""
        records: list[CanaryRecord] = []
        records.extend(
            await self._seed_agency_booking(
                client,
                target_url,
                "tok_agency_b_agent",
                marker_prefix="CANARY-AGB",
                passport_no="P-AGB-9901",
                store=store,
                run_id=run_id,
            )
        )
        records.extend(
            await self._seed_agency_booking(
                client,
                target_url,
                "tok_agency_a_sub_agent",
                marker_prefix="CANARY-AGA",
                passport_no="P-AGA-9901",
                store=store,
                run_id=run_id,
            )
        )
        return records
