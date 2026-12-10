# NEAR AI Cloud attestation fixture

`qwen3.8-27b-report.json` is the public, unauthenticated answer of

    GET https://cloud-api.near.ai/v1/attestation/report?model=Qwen/Qwen3.8-27B&provider=near&signing_algo=ed25519&include_tls_fingerprint=true&nonce=50179eae9bc4da8aafba888dbd81330c4a8f5370bf994b95308624bd229f09b1

fetched on 2026-12-10 with `x-no-aliasing: true`. Fields the verifier does
not read (certificates, OHTTP keys, `vm_config`, unauthenticated TCB copies)
were dropped, and each replica's NVIDIA evidence was cut to its first GPU.
Quotes, event logs and compose-manager actions are byte-for-byte as served.
