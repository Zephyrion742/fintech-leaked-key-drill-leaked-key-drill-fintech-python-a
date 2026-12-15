from src.leaked_key_drill import PaymentEvent, decide_payment, verify_notification


def test_high_risk_payment_is_held_and_notification_is_authenticated() -> None:
    event = PaymentEvent("p-1", "m-1", 1250, "high")
    notification = decide_payment(event)
    payload = b"payment=p-1;action=hold"
    import hashlib
    import hmac
    signature = hmac.new(b"audit-secret", payload, hashlib.sha256).hexdigest()

    assert notification.action == "hold"
    assert verify_notification(payload, signature, "audit-secret") is True

