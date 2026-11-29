# CLSC-256-AEAD v8 — preliminary research review brief

## Purpose

CLSC is an experimental authenticated-encryption session design built around a proposed 512-bit
permutation/duplex sponge and a separate post-quantum key-encapsulation ratchet. The present release
is intended for technical review and falsification, not deployment.

## Construction under review

- **Permutation:** 512-bit state, eight 64-bit words; 20-round permutation in the current
  implementation. A round injects two constants and applies two four-word transformations.
- **Four-word step:** modular additions, XORs, rotations, and the nonlinear term
  `2 * ((b | 1) * (c | 1)) mod 2^64`.
- **Sponge:** 256-bit rate and 256-bit capacity; domain-separated absorption and output.
- **Session layer:** independent directional chains, per-message key derivation, authenticated
  headers/AAD, replay handling, and bounded skipped-message keys.
- **PQ component:** a custom rank-2 Module-LWE construction with `n=256`, `q=3329`, followed by
  an FO-style transform and implicit rejection. It is ML-KEM-inspired, **not ML-KEM/FIPS 203**.

## What is established in this release

1. The four-word step is bijective by construction. The inverse equations are in
   `PERMUTATION_SPEC.md`; executable inverse code is covered by tests.
2. The full 512-bit round is bijective because it is a composition of disjoint bijective steps
   and invertible constant injections.
3. The negacyclic polynomial multiplication implementation is checked against a straightforward
   reference calculation in the unit tests.
4. The protocol regression suite currently passes 22 tests covering round trips, tampering,
   replay, reflection, reordering, delayed packets, state preservation after forgery, and PQ-ratchet
   scenarios.
5. A deterministic avalanche experiment is provided to reproduce basic diffusion measurements.

## What is not established

- No security proof for the permutation, sponge, AEAD construction, KEM, or complete protocol.
- No serious differential, linear, rotational, algebraic, integral, invariant-subspace, or other
  cryptanalytic evaluation of the permutation.
- No demonstrated IND-CCA proof for the custom KEM and no claim of equivalence to ML-KEM.
- No constant-time guarantee; the implementation is Python and is not side-channel hardened.
- No independent audit, certification, or production-readiness claim.
- Novelty relative to the literature has not yet been established by a systematic literature review.

## Questions for an external reviewer

1. Does the proposed four-word step exhibit exploitable differential or rotational structure?
2. Are the round schedule and constant injection adequate, and what reduced-round distinguishers
   can be found?
3. Does the sponge's absorption/squeezing/domain-separation design support a defensible security
   argument, or should the construction be redesigned before further work?
4. Is the custom Module-LWE CPA/KEM construction mathematically sound under its exact sampling,
   ring, encoding, and FO-transform definitions?
5. What protocol-level issues arise from key establishment, KEM public-key authentication,
   rekey timing, packet loss, and compromise recovery?

## Reproduction

From the project root:

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python audit/permutation_analysis.py
pip install -e '.[audit]'
PYTHONPATH=src python audit/audit_v8.py
```

The throughput script is diagnostic only. It compares different implementation layers and must
not be used to claim that CLSC is faster or more secure than a standardized AEAD.
