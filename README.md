# Dual-Gate Custody: Threshold Authorization with Authenticated Member Contributions

A minimal reference implementation of the dual-gate custody protocol. The construction provides MPC-equivalent threshold custody authorization using only standard cryptographic primitives: a prime field, Shamir secret sharing, a hash function, and any signature scheme.

No novel cryptography is required. No dependency on any specific signature family.

Reference implementation for the paper: Dariia Porechna, [Threshold Authorization Without Threshold Signatures: Signature-Agnostic MPC Custody](https://arxiv.org/abs/2607.08226), arXiv:2607.08226, 2026.

## The problem

MPC custody distributes a signing key so that no single compromise moves funds. For ECDSA this works via threshold signatures (CMP/GG, FROST). Hash-based post-quantum signatures (SPHINCS+/SLH-DSA) cannot be threshold-signed — there is no algebraic structure to distribute the signing computation.

## The solution

Do not threshold the signature. Threshold the authorization instead.

Two gates must both pass over the same canonical message for a custody operation to execute:

- **Gate 1 (authentication):** Each approving member signs a contribution envelope with their registered key. Any signature scheme works — the construction is agnostic.
- **Gate 2 (authorization):** The enforcement layer reconstructs an affine authorization value from the signed evaluation shares using Lagrange interpolation.

```
Setup:
  JRSS distributes Shamir shares of (k1, k2) — no party knows the full coefficients.
  Dealing is verifiable: unless every member can confirm it was dealt a share of
    the same degree-(t-1) polynomial as everyone else, the setup aborts.

Per operation:
  x = H("custody-affine-x" || M || coeff_id)
  Each member i computes: share_i = [k1]_i * x + [k2]_i
  Each member i signs: sig_i = Sign(sk_i, envelope(M, coeff_id, i, share_i))

Verification:
  Check t valid signatures from distinct registered members.
  Bind coeff_id to M on the first valid contribution; reject any later
    contribution on that slot carrying a different message.
  Lagrange-interpolate the shares to reconstruct sigma = k1*x + k2.
  Consume the coefficient ID so it cannot be reused.
```

That's it.

## Security properties

| Property | Guarantee | Basis |
|---|---|---|
| Threshold secrecy | < t shares reveal zero information about (k1, k2) | Shamir (information-theoretic) |
| Unforgeability | Forgery probability 1/p ~ 2^{-256} | Schwartz-Zippel (information-theoretic) |
| Message binding | Cannot retarget a contribution to a different operation | Envelope signature (EUF-CMA) |
| Coefficient reuse prevention | Same coefficients cannot be evaluated twice, and a revealed slot cannot be retargeted to another message | Finality + coefficient-id consumption + message binding on first contribution |
| Verifier independence | Enforcement layer cannot produce gate 2, only verify it | Verifier holds no coefficient shares of its own; under the hash-committed profile a slot's shares become public only when that slot is opened |
| Setup consistency | Every member ends up on one degree-(t-1) polynomial, or the setup aborts | Rust reference: Pedersen commitments (discrete log). TypeScript ceremony: symmetric bivariate dealing with pairwise checks (information-theoretic, PQ-clean) |

## What this demo tests

13 tests covering the full protocol:

| Test | What it verifies |
|---|---|
| `test_2_of_3_happy_path` | 2-of-3 quorum authorizes successfully |
| `test_3_of_5_happy_path` | 3-of-5 quorum authorizes successfully |
| `test_any_quorum_reconstructs_same_sigma` | Any t-of-n subset of all n members reconstructs the same authorization value |
| `test_different_messages_different_sigma` | Different operations produce different authorization values |
| `test_below_threshold_rejected` | Fewer than t contributions are rejected |
| `test_coefficient_reuse_rejected` | Reusing a consumed coefficient ID is rejected |
| `test_wrong_signature_rejected` | A forged signature (wrong key) is rejected |
| `test_message_substitution_rejected` | A relay substituting the message is rejected |
| `test_duplicate_member_rejected` | Same member contributing twice is rejected |
| `test_multiple_operations_sequential` | Multiple operations with different coefficient slots succeed sequentially |
| `roundtrip_2_of_3` | Shamir 2-of-3 reconstructs correctly |
| `roundtrip_3_of_5` | Shamir 3-of-5 reconstructs correctly |
| `below_threshold_gives_wrong_value` | Below-threshold Shamir reconstruction gives wrong value |

## Running

```bash
# Rust reference (Ed25519 Gate 1 stand-in)
cargo test

# TypeScript port + JRSS ceremony crypto
npm install
npm test
```

## Architecture

```
src/                  — Rust reference
  lib.rs
  field.rs            — domain-separated hash-to-field (secp256k1 Fr, p ~ 2^256)
  shamir.rs           — Shamir split / Lagrange reconstruct
  protocol.rs         — JRSS setup, approve, authorize
  pedersen.rs

tests/
  dual_gate.rs        — end-to-end protocol tests

ts/                   — TypeScript port (@eternax/dual-gate-mpc)
  field.ts / shamir.ts / protocol.ts
  ceremony-crypto.ts  — ML-KEM-768 + AES-GCM share packaging, SLH-DSA request auth

contracts/
  CustodyGate.sol     — EVM Gate 2 enforcer (hash-commit openings + Lagrange)

scripts/
  test-ts-lib.ts      — TypeScript smoke tests
```

Consumers (e.g. Pluto testnet tooling) depend on the npm package and compile
`contracts/CustodyGate.sol` via Hardhat.

## Dependencies

**Rust:** `ark-ff`, `ark-secp256k1`, `ed25519-dalek`, `sha2`, `rand`

**TypeScript:** `@noble/hashes`, `@noble/post-quantum` (ML-KEM-768 for ceremony packaging, SLH-DSA for ceremony authentication)

Gate 1 uses Ed25519 as a concrete stand-in in the Rust demo. In production, substitute SLH-DSA (post-quantum), ML-DSA, ECDSA, or any EUF-CMA-secure scheme. Gate 2 does not change. The Solidity `CustodyGate` assumes Gate 1 is already satisfied by the surrounding tx authentication layer.

## What this is not

- Not a threshold signature scheme. No signing key is distributed.
- Not a multisig. Below-threshold shares reveal zero information (information-theoretic, not computational).
- Not dependent on SILMARILS or any novel cryptographic primitive.
- Not production-ready. This is a protocol demonstration, not hardened code. Missing: constant-time field operations, side-channel protection, serialization, networking, persistent state.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option.

Redistributions must retain the attribution in [NOTICE](NOTICE). If you use this software or the dual-gate protocol design in academic work, please cite the paper referenced in [CITATION.cff](CITATION.cff).
