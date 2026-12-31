# KubeTEE attestation fixtures

- `attestation.json`: one `GET https://llm.kubetee.ai/v1/attestation?nonce=<nonce>`
  response, captured verbatim 2026-11-04 (pod `litellm-5dcbc54579-7rm6g`). It
  is `kubetee.attestation.v1` evidence: the TDX quote, the CC event log, the
  echoed nonce, the TLS-possession proof, and the `keyset` and `bindings` whose
  statement the quote's `report_data` binds.
- `session_leaf.der`: the leaf certificate `llm.kubetee.ai` serves. The
  response's `tls_cert_sha256` and its keyset's `spki_sha256` both name it.
- `collateral.json`: the Intel `QuoteCollateralV3` for that quote, fetched the
  same day from Phala's PCCS. Tests verify the quote offline at a fixed time
  inside its validity window.

`test_ca.der`, `test_leaf.der` and `test_leaf_key.pk8` are a throwaway PKI for
the tests' local TLS upstream: a root trusted only by those tests and an RSA
leaf for `llm.kubetee.ai` it signed. The key protects nothing.

`custody_leaf.der` and `custody_leaf_key.pk8` are a throwaway self-signed
P-256 certificate/key pair for `llm.kubetee.ai` (the key protects nothing).
Synthetic v2 bindings use this key as the per-boot key, so the binding leaf
carries the quote-bound key, as TLS-key custody requires. Generated with:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -outform DER -out custody_leaf_key.pk8
openssl req -x509 -new -key custody_leaf_key.pk8 -keyform DER -subj "/CN=llm.kubetee.ai" \
  -addext "subjectAltName=DNS:llm.kubetee.ai" -addext "basicConstraints=critical,CA:FALSE" \
  -not_before 20260101000000Z -not_after 21270101000000Z -outform DER -out custody_leaf.der
```

## `snp/`

- `v2-snp-custody.json`: one `GET https://llm.kubetee.ai/v1/attestation?nonce=<nonce>`
  response on AMD SEV-SNP, captured verbatim 2026-12-08T10:34:54Z (pod
  `litellm-b7b8c4497-f8p85`), and `custody-session-leaf.der`, the leaf of the
  same TLS connection. The leaf's key is the statement's per-boot key.
- `tee-measurements-v170.json`: the unmodified signed release document at
  `https://kubetee.ai/.well-known/tee-measurements.json` (version 170), fetched
  2026-12-19. The compiled initial signed head and GM-reviewed production
  release pairs are pinned to this document.
- `tee-measurements-v74.json`: the earlier signed release document (version 74)
  that lists the captured 2026-12-08 response's `(measurement, host_data)` pair;
  the historical capture test uses this snapshot.
- `collateral/amd-genoa-crl.der`: AMD's ARK-issued CRL for that capture's
  processor generation, `https://kdsintf.amd.com/vcek/v1/Genoa/crl`, fetched
  2026-12-11 (`lastUpdate` 2026-11-24, `nextUpdate` 2027-01-09). The other
  files in `collateral/` are a synthetic issuer and its CRLs.
- `appraisal-receipt-v1.json`: the golden receipt issued for that capture
  under the v74 document. Integration tests replay it with an injected approval
  for the captured pair; production defaults refuse it because GM withdrew that
  release from the current approved list.
- `v2-snp-live.json` and `session-leaf.der`: an earlier capture served under a
  TLS key that is not its per-boot key. It fails TLS-key custody.
