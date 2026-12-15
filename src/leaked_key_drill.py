"""A small, typed service for a fintech leaked-key response drill."""

from __future__ import annotations

import hashlib
import hmac
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any

class InfraiError(RuntimeError):
    def __init__(self, code: str, detail: Any, status: int) -> None:
        super().__init__(f"Infrai request rejected ({code})")
        self.code = code
        self.detail = detail
        self.status = status


class InfraiClient:
    def __init__(self, key: str, base_url: str = "https://api.infrai.cc/v1") -> None:
        self.key = key
        self.base_url = base_url.rstrip("/")

    def request(self, method: str, path: str, *, body: dict[str, Any] | None = None,
                params: dict[str, str] | None = None) -> dict[str, Any]:
        import requests

        headers = {"Authorization": f"Bearer {self.key}", "Accept": "application/json"}
        for attempt in range(3):
            response = requests.request(method=method, url=f"{self.base_url}{path}",
                                        headers=headers, json=body, params=params, timeout=20)
            envelope = response.json()
            if response.status_code != 429:
                break
            delay = response.headers.get("Retry-After")
            time.sleep(float(delay) if delay else 2 ** attempt)
        if not envelope.get("ok"):
            error = envelope.get("error", {})
            raise InfraiError(str(error.get("code", "REQUEST_REJECTED")), error, response.status_code)
        if response.status_code == 429:
            raise InfraiError("RATE_LIMITED", envelope.get("error", {}), response.status_code)
        if response.status_code >= 500:
            raise requests.HTTPError(f"Infrai server response: {response.status_code}")
        return envelope

    def suspect_compromise(self, key_id: str) -> dict[str, Any]:
        return self.request("POST", f"/account/keys/suspected_compromise/{key_id}",
                            body={"confirmed_leak": True, "auto_rotate": False})

    def search_logs(self, intent: str) -> dict[str, Any]:
        return self.request("GET", "/logs/search", params={"q": intent})

    def create_demo_key(self, name: str) -> dict[str, Any]:
        return self.request("POST", "/account/keys/create", body={
            "name": name,
            "idempotency_key": str(uuid.uuid4()),
        })

    def rotate_demo_key(self, key_id: str) -> dict[str, Any]:
        return self.request("POST", f"/account/keys/rotate/{key_id}", body={
            "grace_hours": 0,
            "idempotency_key": str(uuid.uuid4()),
        })

    def revoke_demo_key(self, key_id: str) -> dict[str, Any]:
        return self.request("DELETE", f"/account/keys/revoke/{key_id}")


@dataclass(frozen=True)
class PaymentEvent:
    payment_id: str
    merchant_id: str
    amount_usd: int
    risk_level: str


@dataclass(frozen=True)
class AuditNotification:
    event: PaymentEvent
    action: str
    reason: str


def decide_payment(event: PaymentEvent) -> AuditNotification:
    if event.risk_level in {"high", "critical"}:
        return AuditNotification(event, "hold", "manual review after credential exposure")
    return AuditNotification(event, "allow", "credential exposure was outside this payment scope")


def verify_notification(payload: bytes, signature: str, secret: str) -> bool:
    expected = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def run_drill(client: InfraiClient, leaked_key_id: str, event: PaymentEvent) -> dict[str, Any]:
    incident = client.suspect_compromise(leaked_key_id)
    blast_radius = client.search_logs("fintech leaked api key response")
    temporary = client.create_demo_key("leaked-key-drill-temporary")
    temporary_id = str(temporary["data"]["key_id"])
    rotated = client.rotate_demo_key(temporary_id)
    client.revoke_demo_key(temporary_id)
    decision = decide_payment(event)
    return {
        "incident": incident["data"],
        "blast_radius": blast_radius["data"],
        "temporary_key_rotation": rotated["data"],
        "payment_action": decision.action,
        "audit_reason": decision.reason,
    }


def main() -> None:
    key = os.environ["INFRAI_API_KEY"]
    client = InfraiClient(key)
    event = PaymentEvent("payment-demo-001", "merchant-demo-001", 4200, "high")
    result = run_drill(client, os.environ["LEAKED_KEY_ID"], event)
    print(result)


if __name__ == "__main__":
    main()
