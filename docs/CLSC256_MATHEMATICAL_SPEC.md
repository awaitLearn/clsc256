# CLSC-256-AEAD v8 — Mathematical and Algorithmic Specification

**Version:** research build 0.9.0  
**Status:** implementation-oriented specification; not a security proof or standard.

This document describes the construction implemented in `src/clsc256/protocol.py`. It deliberately distinguishes exact implementation behavior from security claims. All integer operations on 64-bit state words are modulo \(2^{64}\), unless stated otherwise. Byte strings are encoded exactly as specified below.

## 1. Notation and primitive functions

- \(\|\) denotes byte-string concatenation.
- \(\oplus\) denotes bitwise XOR.
- \(\operatorname{ROTL}_n(x)\) is 64-bit left rotation by \(n\) bits.
- \([x]_q\) denotes the least non-negative residue modulo \(q\).
- \(H_{p,d,k}(m)\) denotes BLAKE2b with digest length \(d\), optional key \(k\), and personalization string \(p\). The implementation uses Python's `hashlib.blake2b` and `hashlib.shake_256`.
- \(XOF(m,L)\) denotes the first \(L\) bytes of SHAKE256 applied to \(m\).

BLAKE2b personalization strings are the literal ASCII byte strings shown in each equation. All integer fields in protocol headers and message contexts are unsigned big-endian unless a polynomial serialization rule explicitly says otherwise.

## 2. The 512-bit SpongeARX permutation

### 2.1 State

The permutation state is eight 64-bit words:

\[
S=(s_0,s_1,\ldots,s_7)\in(\mathbb Z/2^{64}\mathbb Z)^8.
\]

The nominal sponge rate is 256 bits (words \(s_0,\ldots,s_3\)); the capacity is 256 bits (words \(s_4,\ldots,s_7\)).

### 2.2 Nonlinear term and quarter-round

Define

\[
F(b,c)=2\big((b\mathbin{|}1)(c\mathbin{|}1)\big)\bmod 2^{64}.
\]

For input \((a_0,b_0,c_0,d_0)\), compute in this exact order:

\[
\begin{aligned}
a_1&=a_0+b_0,\\
d_1&=\operatorname{ROTL}_{32}(d_0\oplus a_1),\\
c_1&=c_0+d_1,\\
b_1&=\operatorname{ROTL}_{24}(b_0\oplus c_1),\\
a_2&=a_1+b_1+F(b_1,c_1),\\
d_2&=\operatorname{ROTL}_{16}(d_1\oplus a_2),\\
c_2&=c_1+d_2,\\
b_2&=\operatorname{ROTL}_{63}(b_1\oplus c_2).
\end{aligned}
\]

The output is \((a_2,b_2,c_2,d_2)\). Every addition is modulo \(2^{64}\).

### 2.3 Exact inverse of the quarter-round

Given \((a_2,b_2,c_2,d_2)\), recover the input in reverse dependency order:

\[
\begin{aligned}
b_1&=\operatorname{ROTL}_{1}(b_2)\oplus c_2,\\
c_1&=c_2-d_2,\\
d_1&=\operatorname{ROTL}_{48}(d_2)\oplus a_2,\\
a_1&=a_2-b_1-F(b_1,c_1),\\
b_0&=\operatorname{ROTL}_{40}(b_1)\oplus c_1,\\
c_0&=c_1-d_1,\\
d_0&=\operatorname{ROTL}_{32}(d_1)\oplus a_1,\\
a_0&=a_1-b_0.
\end{aligned}
\]

This establishes that the implemented quarter-round is bijective. It does **not** establish pseudorandomness or cryptographic security.

### 2.4 Twenty-round state permutation

The implementation contains the following 20 64-bit round constants (hexadecimal):

\[
\begin{split}
RC=(&243F6A8885A308D3,13198A2E03707344,A4093822299F31D0,082EFA98EC4E6C89,\\
&452821E638D01377,BE5466CF34E90C6C,C0AC29B7C97C50DD,3F84D5B5B5470917,\\
&9216D5D98979FB1B,D1310BA698DFB5AC,2FFD72DBD01ADFB7,B8E1AFED6A267E96,\\
&BA7C9045F12C7F99,24A19947B3916CF7,0801F2E2858EFC16,636920D871574E69,\\
&A458FEA3F4933D7E,0D95748F728EB658,718BCD5882154AEE,7B54A41DC25A59B5).
\end{split}
\]

For round \(r\in\{0,\ldots,19\}\), first inject

\[
s_0\leftarrow s_0\oplus RC_r,\qquad
s_4\leftarrow s_4+\operatorname{ROTL}_{17}(RC_r).
\]

Then apply two disjoint quarter-rounds:

- If \(r\) is even: \(QR(s_0,s_1,s_4,s_5)\) and \(QR(s_2,s_3,s_6,s_7)\).
- If \(r\) is odd: \(QR(s_0,s_3,s_5,s_6)\) and \(QR(s_2,s_1,s_7,s_4)\).

The permutation is the composition of 20 such rounds. Since each quarter-round is bijective and constant injection is bijective, each round and the full composition are bijections. No claim about differential, linear, rotational, algebraic, or related-key resistance follows from this fact.

### 2.5 Sponge initialization

The four 64-bit initialization constants are

\[
C=(617078653320646E,79622D326B206574,657870616E642033,322D62797465206B).
\]

A 32-byte key is parsed as four big-endian words \(k_0,\ldots,k_3\). A 16-byte nonce is parsed as two big-endian words \(n_0,n_1\). For sequence number \(q\), initialize

\[
S_0=(C_0\oplus k_0,C_1\oplus k_1,C_2\oplus k_2,C_3\oplus k_3,
 k_0\oplus n_0,k_1\oplus n_1,k_2\oplus q,k_3\oplus\operatorname{ROTL}_{32}(q)).
\]

Apply the 20-round permutation before absorbing input.

### 2.6 Absorb, squeeze, and final tag

For a 32-byte block \(B\), parse four big-endian words \(w_0,\ldots,w_3\). With domain value \(D\), update

\[
s_i\leftarrow s_i\oplus w_i\ (0\le i<4),\qquad s_7\leftarrow s_7\oplus D,
\]

then apply 12 permutation rounds.

Squeezing returns \(s_0\|s_1\|s_2\|s_3\) as 32 big-endian bytes and then applies 12 permutation rounds.

Finalization updates

\[
s_4\leftarrow s_4\oplus\texttt{FF00FF00FF00FF00},
\]

applies 20 rounds, and returns \(s_4\|s_5\|s_6\|s_7\) as a 32-byte tag.

## 3. Message and session key derivation

Let the 32-byte root key be \(RK\). The directional chain keys are initialized as

\[
CK_{I\to R}=H_{\texttt{CHAIN\_V8},32,RK}(\texttt{INIT\_TO\_RESP\_V8}),
\]

\[
CK_{R\to I}=H_{\texttt{CHAIN\_V8},32,RK}(\texttt{RESP\_TO\_INIT\_V8}).
\]

The initiator uses the first chain for sending and the second for receiving; the responder uses the reverse assignment. Both sequence counters start at 1.

For sequence number \(q\), encode \(q\) as 8-byte big-endian \(Q\). Given chain key \(CK_q\), derive

\[
MK_q=H_{\texttt{MSGKEY\_V8},32,CK_q}(\texttt{MK}\|Q),
\]

\[
CK_{q+1}=H_{\texttt{NEXTCHAIN\_V8},32,CK_q}(\texttt{CK}\|Q).
\]

Given nonce \(N\), derive the per-message keys and 16-byte commitment:

\[
CTX=\texttt{CLSC-256-AEAD-V8}\|N\|Q,
\]

\[
K_E=H_{\texttt{ENC\_V8},32,MK_q}(CTX),\quad
K_M=H_{\texttt{MAC\_V8},32,MK_q}(CTX),
\]

\[
COM=H_{\texttt{KCM\_V8},16,\epsilon}(K_E\|K_M).
\]

Here \(\epsilon\) means an unkeyed BLAKE2b invocation.

## 4. Nonce, header, associated data, and encryption

### 4.1 Nonce construction

For plaintext \(P\), associated data \(A\), and a fresh 16-byte random string \(R\), the implementation computes

\[
N=H_{\texttt{NONCE\_V8},16,MK_q}
(R\|\operatorname{BE64}(|A|)\|\operatorname{BE64}(|P|)\|A\|P).
\]

Thus the nonce is both randomized and bound to the message content. This design choice has not been independently analyzed; it must not be assumed to provide a formal misuse-resistance guarantee.

### 4.2 Header format

A symmetric packet header is

\[
HEADER=FLAGS_{1}\|Q_{8}\|N_{16}\|COM_{16}.
\]

For a post-quantum ratchet packet, append

\[
FP_{8}\|PK^{new}_{1056}\|CT_{KEM,1536}.
\]

The integer sequence number is big-endian. The packet body is ciphertext followed by a 32-byte sponge tag and a 32-byte outer MAC.

### 4.3 AAD/header framing

Construct

\[
F=\operatorname{BE32}(|A|)\|\operatorname{BE32}(|HEADER|)\|A\|HEADER.
\]

Append ISO/IEC 7816-4 style padding to a multiple of 32 bytes: one byte `0x80`, followed by zero bytes. Absorb each 32-byte block with domain \(D=0x02\).

### 4.4 Plaintext padding and duplex encryption

Pad plaintext to a positive multiple of 64 bytes:

\[
P'=P\|\texttt{80}\|\texttt{00}^{t},
\]

where \(t\) is chosen so that \(|P'|\equiv0\pmod{64}\). Even an already aligned plaintext receives a full 64-byte padding block.

Initialize SpongeARX512 with \((K_E,N,Q)\), absorb the framed AAD/header, then process \(P'\) in 32-byte blocks. For each block \(i\):

\[
Z_i=\operatorname{SqueezeRate}(S_i),\quad C_i=P'_i\oplus Z_i,
\]

then absorb \(C_i\) with domain \(D=0x04\). Concatenate the \(C_i\) blocks into ciphertext \(C\). Finalize the sponge to obtain \(TAG_S\).

### 4.5 Outer MAC

Compute

\[
M=H_{\texttt{OMAC\_V8},32,K_M}(
ID\|\operatorname{BE64}(|A|)\|\operatorname{BE64}(|HEADER|)\|A\|HEADER\|C\|TAG_S),
\]

where \(ID=\texttt{CLSC-256-AEAD-V8}\).

The final packet is

\[
PACKET=HEADER\|C\|TAG_S\|M.
\]

### 4.6 Decryption and acceptance

The receiver derives \(K_E,K_M,COM\), checks the commitment and outer MAC using constant-time byte comparison, reconstructs the sponge state, decrypts the ciphertext, checks the sponge tag, and only then removes the padding. A packet is accepted only if all checks succeed. The session receive-chain state is committed only after successful packet authentication.

## 5. Module-LWE-style KEM implemented by this version

This section records implementation parameters and equations. The construction is custom and is **not ML-KEM / FIPS 203**.

### 5.1 Ring and parameters

\[
R_q=\mathbb Z_q[x]/(x^{256}+1),\quad q=3329,\quad k=2,
\]

with \(\eta_1=3\) and \(\eta_2=2\). Polynomial coefficients are represented in \([0,q-1]\). Multiplication is negacyclic convolution:

\[
(a\cdot b)_i=\left(\sum_{j=0}^{i}a_jb_{i-j}-\sum_{j=i+1}^{255}a_jb_{256+i-j}\right)\bmod q.
\]

Vector and matrix operations use this ring. The public matrix is generated from a 32-byte seed \(\rho\) by SHAKE256 rejection sampling: for each pair \((i,j)\), consume little-endian 12-bit candidates from \(XOF(\rho\|i\|j)\), accepting candidates below 3329 until 256 coefficients are obtained.

### 5.2 Noise sampling

The centered-binomial sampler consumes SHAKE256 output and maps each coefficient to

\[
X=\operatorname{HW}(u)-\operatorname{HW}(v)\pmod q,
\]

where \(u,v\) are consecutive \(\eta\)-bit groups. The exact byte seed and one-byte nonce assignments are those in `ModuleLWEKEM._cbd`.

### 5.3 Key generation

Generate independent random 32-byte strings \(d,z\). Compute

\[
(\rho,\sigma)=XOF(\texttt{KEYGEN}\|d,64),
\]

split into two 32-byte values. Generate \(A\in R_q^{2\times2}\) from \(\rho\), sample \(s,e\in R_q^2\) using \(\eta_1\), and compute

\[
t=A s+e\pmod q.
\]

The public key is \(PK=\rho\|Encode(t)\). The secret key is \(SK=Encode(s)\|PK\|z\).

### 5.4 CPA encryption

For a 32-byte message \(m\), derive coins

\[
coins=H_{\texttt{MLWE\_COINS\_V8},32,\epsilon}(m\|H_{\epsilon,32,\epsilon}(PK)).
\]

Sample \(r\in R_q^2\) with \(\eta_1\), \(e_1\in R_q^2\) with \(\eta_2\), and \(e_2\in R_q\) with \(\eta_2\). Encode message bit \(m_i\) as \(0\) or \((q+1)/2=1665\) in coefficient \(i\), using least-significant-bit-first order within each byte; call the resulting polynomial \(EncodeMsg(m)\). Compute

\[
u=A^T r+e_1\pmod q,
\]

\[
v=t^T r+e_2+EncodeMsg(m)\pmod q.
\]

The CPA ciphertext is \(ct=Encode(u)\|Encode(v)\).

### 5.5 CPA decryption

Parse \(s,u,v\) and compute

\[
d=v-s^T u\pmod q.
\]

Recover bit \(m_i=1\) if \(q//4\le d_i\le(3q)//4\), otherwise recover 0. Pack bits least-significant-bit-first into 32 bytes.

### 5.6 Encapsulation and implicit rejection

Encapsulation samples random \(m\in\{0,1\}^{256}\), computes \(ct=CPA.Enc(PK,m,coins(m,PK))\), then returns

\[
SS=H_{\texttt{MLWE\_SS\_V8},32,\epsilon}(m\|H_{\epsilon,32,\epsilon}(ct)).
\]

Decapsulation decrypts \(m'=CPA.Dec(SK,ct)\), re-encrypts to obtain \(ct'\), and checks \(ct=ct'\). It computes

\[
SS_{good}=H_{\texttt{MLWE\_SS\_V8},32,\epsilon}(m'\|H(ct)),
\]

\[
SS_{bad}=H_{\texttt{MLWE\_REJ\_V8},32,\epsilon}(z\|H(ct)),
\]

and returns \(SS_{good}\) if re-encryption matches, otherwise \(SS_{bad}\). The source uses `hmac.compare_digest` for the ciphertext comparison and byte-mask selection for the result. This Python implementation is not constant-time overall.

### 5.7 Encodings and sizes

Each polynomial is encoded as 256 unsigned 16-bit big-endian coefficients (512 bytes). The public key is 32 + 2·512 = 1056 bytes; the ciphertext is 2·512 + 512 = 1536 bytes. No compression or NTT representation is used.

## 6. Post-quantum ratchet and message ordering

For a KEM shared secret \(SS\), update a directional chain by

\[
CK' = H_{\texttt{PQMIX\_V8},32,CK}(\texttt{PQ\_MIX}\|SS).
\]

The sender encapsulates to the peer's authenticated KEM public key, generates a fresh local KEM key pair, mixes the shared secret into the sending chain, and includes the fingerprint of the target peer key, its new public key, and the KEM ciphertext in the packet. The receiver locates the matching local secret key by the 8-byte fingerprint, decapsulates, applies the same chain mix, and records the sender's new public key.

Ordinary packets can be processed out of order within `MAX_SKIP = 64`; up to 256 skipped message keys are retained. A PQ-ratchet packet must arrive exactly at the next expected sequence number. The implementation therefore requires reliable delivery or retransmission for packets carrying a PQ ratchet step. The initial peer KEM public key must be authenticated and distributed externally; this library does not define an identity or key-authentication system.

## 7. Security goals and limits

The implementation aims to provide confidentiality and integrity for authenticated session packets, directional message-key evolution, replay/old-sequence rejection, bounded out-of-order delivery, and a KEM-triggered post-quantum chain update. These are design intentions, not proven properties.

The following are **not established** by this specification or the current tests:

1. IND-CPA/IND-CCA security of the custom KEM or a reduction to Module-LWE.
2. IND-CPA/AEAD security, INT-CTXT security, nonce-misuse resistance, or a formal duplex-sponge bound for the complete construction.
3. Differential, linear, rotational, algebraic, related-key, or integral resistance of the 20-round permutation.
4. Forward secrecy or post-compromise security under a formal adversary model; in particular, compromise of the root key and session state has not been formally analyzed.
5. Constant-time execution, reliable memory erasure, or side-channel resistance in Python.
6. Authentication of peer KEM public keys unless the application supplies an authenticated channel or signature mechanism.
7. Protection against truncation at an application stream boundary beyond the authentication of individual packets.

The quarter-round inverse tests prove reversibility of the specified mapping only. Unit tests and avalanche/diffusion experiments are functional diagnostics, not cryptanalysis. This build is for public research and independent attack, not production use.

## 8. Reproducibility

From the project root:

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
python audit/audit_v8.py
python audit/commit_attacks.py
python audit/permutation_analysis.py
```

A reviewer should independently verify every equation against `src/clsc256/protocol.py`, analyze the custom permutation and KEM, examine the protocol state machine, and report both successful attacks and unresolved assumptions.
