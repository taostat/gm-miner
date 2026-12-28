# NEAR AI Cloud attestation fixture

`qwen3.8-27b-report.json` is the public, unauthenticated answer of

    GET https://cloud-api.near.ai/v1/attestation/report?model=Qwen/Qwen3.8-27B&provider=near&signing_algo=ed25519&include_tls_fingerprint=true&nonce=50179eae9bc4da8aafba888dbd81330c4a8f5370bf994b95308624bd229f09b1

fetched on 2026-12-10 with `x-no-aliasing: true`. Fields the verifier does
not read (certificates, OHTTP keys, `vm_config`, unauthenticated TCB copies)
were dropped, and each replica's NVIDIA evidence was cut to its first GPU.
Quotes, event logs and compose-manager actions are byte-for-byte as served.

`test_ca.der`, `test_leaf.der` and `test_leaf_key.pk8` are a throwaway P-256
PKI for the tests' local TLS gateway: a root trusted only by those tests and
a leaf for `cloud-api.near.ai` it signed. The key protects nothing.

`glm-actions-19aea169.json` and `glm-actions-78ca8618.json` are the
compose-manager action logs two instances served for `z-ai/glm-5.3-flash` on
2026-12-23, as returned in the same report. `glm-holders-policy.json` is a
deployment policy that reviews every version those logs name.

`glm-replica-19aea169.json` keeps the quote, replayed RTMR3 log, compose-manager
evidence and compose actions from the 2026-12-28 report.
`glm-checkpoint-19aea169.json` keeps that instance's view and reviewed policy
from the signed checkpoint payload. The captured report adds one replica-key
event to both logs. Tests verify the unmodified captured view through the
model and manager RTMR3 prefixes and renew it at the live boot. Additional
synthetic tests cover a key event in either quote on its own.
