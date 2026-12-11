# NEAR compose allow-list

`compose-allowlist.json` is emitted by `gm-provider-audit emit-attestd` from
the reviewed NEAR compose files. Do not edit it by hand: change the review and
re-emit from this file so the revision continues:

```sh
uv run gm-provider-audit emit-attestd --network mainnet \
  --previous ../gm-miner/attestd/references/near/compose-allowlist.json \
  --output ../gm-miner/attestd/references/near/compose-allowlist.json
```

attestd compiles it in with `include_str!`; see the NEAR section of
`docs/sourcing.md` for how a replica's compose-manager log is checked against it.
