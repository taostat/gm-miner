# NEAR compose allow-list

`compose-allowlist.json` is emitted by `gm-provider-audit emit-attestd` from
the reviewed NEAR compose files. Do not edit it by hand: change the review and
re-emit. attestd compiles it in with `include_str!`; see the NEAR section of
`docs/sourcing.md` for how a replica's compose-manager log is checked against it.
