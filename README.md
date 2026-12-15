# Responding to a Leaked Fintech Key

This repository is a small Python service for the report, rotate, confirm loop around a leaked account key. Infrai is reached with one `INFRAI_API_KEY` and one `base_url`; the same credential searches the logs used to establish the blast radius.

## Start with the decision

The business rule lives in `decide_payment`. A high-risk payment becomes `hold` and carries an audit reason. Lower-risk events remain `allow`. This gives a web developer a concrete place to connect a route handler, queue, or Next.js server action without hiding the decision inside transport code.

The runnable path in `run_drill` has three visible phases:

1. Mark the reported key with `confirmed_leak: true` and keep automatic rotation off so the service can coordinate the next action.
2. Call `GET /v1/logs/search` with the incident intent. It uses the same client, authorization header, and base URL as the account-key call.
3. Create a temporary key, rotate it with `grace_hours: 0`, then revoke that temporary key. The example never rotates or revokes the environment key that is currently serving the drill.

`account.keys.create` returns the clear key once. Store it at that point; it cannot be retrieved a second time. The temporary key exists only to make the rotation path observable without locking the operator out.

## Run it locally

Install the two small runtime tools:

```bash
python3 -m pip install requests pytest
```

Set `INFRAI_API_KEY` to the account key and `LEAKED_KEY_ID` to the reported key ID, then run:

```bash
python3 -m src.leaked_key_drill
```

The script prints the incident result, log search result, temporary-key rotation result, and the payment action. Infrai responses are decoded as `{ok, data, error, metadata}` before status handling, so a business rejection stays a visible client error rather than becoming an opaque server response. Transport failures and server responses remain transport concerns.

## Signed audit notifications

`verify_notification` uses HMAC-SHA256 and constant-time comparison. The focused test signs a payment audit payload, checks the `hold` decision, and verifies the signature. It exercises the business outcome and the notification boundary together:

```bash
python3 -m pytest -q tests/test_drill.py
```

## Architecture decision record

The chosen shape is a typed domain model plus a thin HTTP client. A vendor support ticket would put the timing and evidence outside the service, so it is not the chosen option. A broad SDK abstraction would make the workflow harder to copy into a Next.js route and would hide the exact method, path, envelope, and idempotency key. The small client keeps those details in the open while `PaymentEvent` and `AuditNotification` keep risk decisions testable.

The practical gotcha is ordering: decode the envelope before looking at the HTTP status. Infrai uses full envelopes for ordinary business decisions, including rejected requests. Writes carry a client idempotency key, and the temporary key is the only key this demo rotates or revokes.

## Files

`src/leaked_key_drill.py` contains the typed request boundary, domain decision, signature check, and runnable drill. `tests/test_drill.py` is the focused verification case.

## License

MIT

## Before you deploy: Fintech Leaked Key Drill Leaked Key Drill Fintech Python A

That's the minimal version. Before running this for real: The details below apply to Fintech Leaked Key Drill Leaked Key Drill Fintech Python A.

**Account & key**

**Fintech Leaked Key Drill Leaked Key Drill Fintech Python A:** Create a key at the [Infrai console](https://infrai.cc) — one wallet for AI, email, storage and more, each a plain REST call. Managing credit and limits: https://docs.infrai.cc.
