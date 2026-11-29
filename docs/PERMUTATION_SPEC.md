# CLSC SpongeARX512 — permutation structure note

Status: mathematical implementation note for research review. This is **not** a security proof.

## State and arithmetic

The permutation state is eight 64-bit words

\[
S=(s_0,s_1,\ldots,s_7)\in(\mathbb Z/2^{64}\mathbb Z)^8.
\]

All additions and subtractions are modulo \(2^{64}\). `ROTL_n` is rotation of a 64-bit word by `n` bits. XOR is bitwise XOR. Define

\[
F(b,c)=2((b\mathbin{|}1)(c\mathbin{|}1))\pmod {2^{64}}.
\]

## Four-word transformation

For input \((a_0,b_0,c_0,d_0)\), `_qr` computes the following sequence:

\[
\begin{aligned}
 a_1 &= a_0+b_0,\\
 d_1 &= \operatorname{ROTL}_{32}(d_0\oplus a_1),\\
 c_1 &= c_0+d_1,\\
 b_1 &= \operatorname{ROTL}_{24}(b_0\oplus c_1),\\
 a_2 &= a_1+b_1+F(b_1,c_1),\\
 d_2 &= \operatorname{ROTL}_{16}(d_1\oplus a_2),\\
 c_2 &= c_1+d_2,\\
 b_2 &= \operatorname{ROTL}_{63}(b_1\oplus c_2).
\end{aligned}
\]

Every assignment is invertible when its right-hand-side inputs are known: modular addition is inverted by subtraction, XOR by XOR, and rotation by the opposite rotation. The nonlinear term does not prevent inversion because it is a function only of the already recoverable \(b_1,c_1\), and is therefore subtracted after those values are recovered.

Given output \((a_2,b_2,c_2,d_2)\), recover the intermediate values in this order:

\[
\begin{aligned}
 b_1 &= \operatorname{ROTL}_{1}(b_2)\oplus c_2,\\
 c_1 &= c_2-d_2,\\
 d_1 &= \operatorname{ROTL}_{48}(d_2)\oplus a_2,\\
 a_1 &= a_2-b_1-F(b_1,c_1),\\
 b_0 &= \operatorname{ROTL}_{40}(b_1)\oplus c_1,\\
 c_0 &= c_1-d_1,\\
 d_0 &= \operatorname{ROTL}_{32}(d_1)\oplus a_1,\\
 a_0 &= a_1-b_0.
\end{aligned}
\]

Thus `_qr_inverse(_qr(x)) = x` for every 256-bit input tuple, not merely for sampled test values. The unit tests check this implementation identity over random states; the algebra above is the actual argument for bijectivity.

## Full 512-bit round

Each round first injects constants:

\[
 s_0\leftarrow s_0\oplus RC_r,\qquad
 s_4\leftarrow s_4+\operatorname{ROTL}_{17}(RC_r),
\]

then applies two `_qr` instances to disjoint four-word subsets. Even rounds use `(s0,s1,s4,s5)` and `(s2,s3,s6,s7)`; odd rounds use `(s0,s3,s5,s6)` and `(s2,s1,s7,s4)`. Since the subsets are disjoint and each `_qr` is bijective, the parallel layer is bijective. The constant injection is also bijective (XOR and modular addition). Therefore each round, and any composition of rounds, is a permutation of the 512-bit state space. `unpermute(rounds)` implements the inverse composition in reverse round order.

## What this establishes — and what it does not

Established by construction:

- the 4-word nonlinear ARX-like step is bijective over 256-bit inputs;
- each 512-bit round is bijective;
- the implementation has an executable inverse used by regression tests.

Not established:

- pseudorandomness or PRP security;
- resistance to differential, linear, rotational, algebraic, integral, invariant-subspace, or rebound-style analysis;
- adequate diffusion for 12- or 20-round configurations;
- sponge indifferentiability or an AEAD security bound;
- security of the custom Module-LWE KEM or the complete session protocol.

Bijectivity is a necessary structural property for a permutation-based sponge, but it is not evidence that the permutation is cryptographically strong.
