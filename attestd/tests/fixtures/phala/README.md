# Phala Confidential AI fixtures

Live captures from `api.redpill.ai` on 2026-12-15. Responses were saved
byte for byte; no credential appears in any file.

## Gateway

- `gateway-attestation.json`: `GET /v1/aci/attestation?nonce=<nonce>`, the
  canonical ACI report, fetched unauthenticated at 1797340276 (13:11:16Z).
  Its `report_data` binds the workload keyset digest and the nonce.
- `gateway-nonce.txt`: the 32-byte random nonce sent, as lowercase hex.
- `gateway-collateral.json`: the Intel `QuoteCollateralV3` for that quote,
  fetched the same day from Phala's PCCS through
  `tee_evidence::fetch_collateral`.

The `api.redpill.ai` TLS SPKI SHA-256 seen that day was
`08ef73dce9d18eeec450dc0e5dabe1a3da2b1d8f06be83e9f8329574fe507e59`, the key
the report's keyset and downstream TLS binding name.

The gateway compose hash, MRTD, RTMR0–2, Base KMS and TLS SPKI match
Phala's [7 December release][gateway]. The model sessions measure the
`fast-eth` KMS provider. On 2026-12-15 each app contract's
`allowedComposeHashes` returned true for its fixture's compose hash.

[gateway]: https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-stable-2026-12-07

## Models

Each of `glm`, `qwen`, `gemma` and `deepseek` is one chat completion:

| Prefix | Model | `served_at` | Session age (s) | HTTP Date lag (s) |
|---|---|---|---|---|
| `glm` | `phala/glm-5.3-uncensored` | 1797336865 | 3395 | 0 |
| `qwen` | `phala/qwen4-35b-a3b-uncensored` | 1797340414 | 2214 | 1 |
| `gemma` | `phala/gemma-4-26b-a4b-uncensored` | 1797340458 | 2412 | 0 |
| `deepseek` | `phala/deepseek-v4.1-flash-1017-uncensored` | 1797340460 | 1589 | 2 |

Each session expires 3,600 seconds after establishment. Session age is
`served_at - established_at`. The HTTP Date lag measures the interval from
`served_at` to the response header. Tests use that header as a fixed clock
for receipt and session replay. The gateway capture has its own clock and
shares a keyset with all four receipts. It was fetched after the GLM call.

- `<prefix>-request.json`: the exact request body, sent with `POST
  /v1/chat/completions` and an API key. The prompt is
  `Reply with the single word OK.`. `max_tokens` is 200 for `glm` and 5 for
  the rest. The SHA-256 of each file equals the receipt's `request.received`
  body hash.
- `<prefix>-response.json`: the exact response body. Its SHA-256 equals the
  receipt's `response.returned` body hash.
- `<prefix>-response-headers.txt`: the response headers, including
  `x-receipt-id` and `x-aci-keyset-digest`.
- `<prefix>-receipt.json`: `GET /v1/aci/receipts/<x-receipt-id>` with the
  same API key.
- `<prefix>-session.json`: `GET /v1/aci/sessions/<session_id>`, unauthenticated,
  for the session the receipt's `upstream.verified` event names. The SHA-256 of
  the file is the session id; the file is already in JCS form.
- `<prefix>-collateral.json`: the Intel collateral for the session's model CVM
  quote, fetched the same day from Phala's PCCS. Each model CVM runs on its
  own platform, so each has its own PCK certificate chain.

NVIDIA NRAS verdicts are not captured; tests sign stand-in verdicts with a
throwaway key, as the other NRAS tests do.
