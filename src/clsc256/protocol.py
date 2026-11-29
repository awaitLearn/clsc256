"""
CLSC-256-AEAD v8 - experimental authenticated encryption session with a post-quantum ratchet.

Building blocks
  * SpongeARX512 : 512-bit ARX permutation (BLAKE2b-style G with an extra multiplicative term),
                   used as a duplex sponge (rate 256 / capacity 256 bits).
  * BLAKE2b      : key schedule, per-message keys, key commitment, outer MAC.
  * ModuleLWEKEM : Module-LWE KEM with Fujisaki-Okamoto transform + implicit rejection.
                   ML-KEM-512-like parameters, NOT FIPS 203 and NOT constant-time (pure Python).

DISCLAIMER: research protocol. No formal proof, no third-party review. Do not use as the only
protection of anything valuable. Generic security of the sponge is ~2^128 (capacity/2), not 2^256.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
from enum import Enum
from typing import Dict, List, Optional, Tuple

MASK64 = 0xFFFFFFFFFFFFFFFF


class CLSCError(Exception):
    """Base error."""


class AuthenticationError(CLSCError):
    """MAC, sponge tag or key commitment check failed."""


class ReplayAttackError(CLSCError):
    """Replayed, stale or too-far-ahead sequence number."""


class PaddingError(CLSCError):
    """Invalid padding (only reachable after authentication)."""


class RatchetDesyncError(CLSCError):
    """Malformed or unusable ratchet / KEM data."""


def _rotl64(x: int, n: int) -> int:
    x &= MASK64
    return ((x << n) | (x >> (64 - n))) & MASK64


def zeroize(buffer: bytearray) -> None:
    """Best-effort wipe. Python may keep other copies of the data; not a guarantee."""
    for i in range(len(buffer)):
        buffer[i] = 0


def _b2(data: bytes, *, key: bytes = b"", size: int = 32, person: bytes = b"") -> bytes:
    return hashlib.blake2b(data, key=key, digest_size=size, person=person).digest()


# ----------------------------------------------------------------------------- padding

def pad_iso7816(data: bytes, block_size: int = 64) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + b"\x80" + b"\x00" * (pad_len - 1)


def unpad_iso7816_ct(padded: bytes, block_size: int = 64) -> bytes:
    if not padded or len(padded) % block_size:
        raise PaddingError("Invalid padded length.")
    last = padded[-block_size:]
    start, found, valid = -1, 0, 1
    for i in range(block_size - 1, -1, -1):
        b = last[i]
        is80, is00 = int(b == 0x80), int(b == 0x00)
        valid &= found | is80 | is00
        capture = (1 ^ found) & is80
        mask = -capture
        start = (i & mask) | (start & ~mask)
        found |= is80
    if not (valid & found):
        raise PaddingError("Corrupted padding.")
    return padded[: -(block_size - start)]


# ----------------------------------------------------------------------------- sponge

class SpongeARX512:
    """512-bit permutation / duplex sponge: 8 x 64-bit words, rate s0..s3, capacity s4..s7."""

    # Hex digits of pi (the Blowfish P-array / S-box constants): nothing-up-my-sleeve numbers.
    ROUND_CONSTANTS = (
        0x243F6A8885A308D3, 0x13198A2E03707344, 0xA4093822299F31D0, 0x082EFA98EC4E6C89,
        0x452821E638D01377, 0xBE5466CF34E90C6C, 0xC0AC29B7C97C50DD, 0x3F84D5B5B5470917,
        0x9216D5D98979FB1B, 0xD1310BA698DFB5AC, 0x2FFD72DBD01ADFB7, 0xB8E1AFED6A267E96,
        0xBA7C9045F12C7F99, 0x24A19947B3916CF7, 0x0801F2E2858EFC16, 0x636920D871574E69,
        0xA458FEA3F4933D7E, 0x0D95748F728EB658, 0x718BCD5882154AEE, 0x7B54A41DC25A59B5,
    )
    INIT_CONSTS = (0x617078653320646E, 0x79622D326B206574,
                   0x657870616E642033, 0x322D62797465206B)

    def __init__(self, key: bytes, nonce: bytes, seq_num: int):
        if len(key) != 32 or len(nonce) != 16:
            raise ValueError("Need 32-byte key and 16-byte nonce.")
        k0, k1, k2, k3 = struct.unpack(">4Q", key)
        n0, n1 = struct.unpack(">2Q", nonce)
        c = self.INIT_CONSTS
        self.s = [c[0] ^ k0, c[1] ^ k1, c[2] ^ k2, c[3] ^ k3,
                  k0 ^ n0, k1 ^ n1, k2 ^ (seq_num & MASK64), k3 ^ _rotl64(seq_num, 32)]
        self.permute(20)

    @staticmethod
    def _qr(a: int, b: int, c: int, d: int) -> Tuple[int, int, int, int]:
        # All arithmetic is in Z/(2^64). Each assignment is reversible in reverse order.
        a = (a + b) & MASK64
        d = _rotl64(d ^ a, 32)
        c = (c + d) & MASK64
        b = _rotl64(b ^ c, 24)
        a = (a + b + (((b | 1) * (c | 1)) << 1)) & MASK64
        d = _rotl64(d ^ a, 16)
        c = (c + d) & MASK64
        b = _rotl64(b ^ c, 63)
        return a, b, c, d

    @staticmethod
    def _qr_inverse(a: int, b: int, c: int, d: int) -> Tuple[int, int, int, int]:
        # Exact inverse of _qr. ROTR(x,n) is ROTL(x,64-n); additions are modulo 2^64.
        b1 = _rotl64(b, 1) ^ c
        c1 = (c - d) & MASK64
        d1 = _rotl64(d, 48) ^ a
        nonlinear = (((b1 | 1) * (c1 | 1)) << 1) & MASK64
        a1 = (a - b1 - nonlinear) & MASK64
        b0 = _rotl64(b1, 40) ^ c1
        c0 = (c1 - d1) & MASK64
        d0 = _rotl64(d1, 32) ^ a1
        a0 = (a1 - b0) & MASK64
        return a0, b0, c0, d0

    def permute(self, rounds: int = 20) -> None:
        s0, s1, s2, s3, s4, s5, s6, s7 = self.s
        for r in range(rounds):
            rc = self.ROUND_CONSTANTS[r % 20]
            s0 ^= rc
            s4 = (s4 + _rotl64(rc, 17)) & MASK64
            if r & 1 == 0:
                s0, s1, s4, s5 = self._qr(s0, s1, s4, s5)
                s2, s3, s6, s7 = self._qr(s2, s3, s6, s7)
            else:
                s0, s3, s5, s6 = self._qr(s0, s3, s5, s6)
                s2, s1, s7, s4 = self._qr(s2, s1, s7, s4)
        self.s = [s0, s1, s2, s3, s4, s5, s6, s7]

    def unpermute(self, rounds: int = 20) -> None:
        """Apply the exact inverse of ``permute(rounds)`` (research/verification API)."""
        s0, s1, s2, s3, s4, s5, s6, s7 = self.s
        for r in range(rounds - 1, -1, -1):
            if r & 1 == 0:
                s0, s1, s4, s5 = self._qr_inverse(s0, s1, s4, s5)
                s2, s3, s6, s7 = self._qr_inverse(s2, s3, s6, s7)
            else:
                s0, s3, s5, s6 = self._qr_inverse(s0, s3, s5, s6)
                s2, s1, s7, s4 = self._qr_inverse(s2, s1, s7, s4)
            rc = self.ROUND_CONSTANTS[r % 20]
            s0 ^= rc
            s4 = (s4 - _rotl64(rc, 17)) & MASK64
        self.s = [s0, s1, s2, s3, s4, s5, s6, s7]

    def absorb_block(self, block32: bytes, domain: int) -> None:
        w = struct.unpack(">4Q", block32)
        for i in range(4):
            self.s[i] ^= w[i]
        self.s[7] ^= domain
        self.permute(12)

    def squeeze_rate(self) -> bytes:
        out = struct.pack(">4Q", *self.s[:4])
        self.permute(12)
        return out

    def finalize_tag(self) -> bytes:
        self.s[4] ^= 0xFF00FF00FF00FF00
        self.permute(20)
        return struct.pack(">4Q", *self.s[4:])

    def destroy(self) -> None:
        self.s = [0] * 8


# ----------------------------------------------------------------------------- KEM

class ModuleLWEKEM:
    """
    Module-LWE KEM, rank 2, q = 3329, n = 256, eta1 = 3 (s, e, r), eta2 = 2 (e1, e2).
    Fujisaki-Okamoto transform with implicit rejection: a modified ciphertext never raises, it
    yields a pseudorandom secret that depends on the secret value z.
    Not FIPS 203 (no NTT, no compression) and not side-channel hardened (pure Python).
    """

    N, Q, K, ETA1, ETA2 = 256, 3329, 2, 3, 2
    POLY_BYTES = N * 2
    VEC_BYTES = K * POLY_BYTES
    PUBLIC_KEY_BYTES = 32 + VEC_BYTES            # 1056
    CIPHERTEXT_BYTES = VEC_BYTES + POLY_BYTES    # 1536
    SECRET_KEY_BYTES = VEC_BYTES + PUBLIC_KEY_BYTES + 32

    # --- ring arithmetic: Kronecker substitution (one big-int product per polynomial product)
    @classmethod
    def _mul(cls, a: List[int], b: List[int]) -> List[int]:
        n, q = cls.N, cls.Q
        ai = int.from_bytes(b"".join(x.to_bytes(5, "little") for x in a), "little")
        bi = int.from_bytes(b"".join(x.to_bytes(5, "little") for x in b), "little")
        raw = (ai * bi).to_bytes(2 * n * 5, "little")
        c = [int.from_bytes(raw[5 * i: 5 * i + 5], "little") for i in range(2 * n)]
        return [(c[i] - c[i + n]) % q for i in range(n)]

    @classmethod
    def _add(cls, a, b):
        return [(x + y) % cls.Q for x, y in zip(a, b)]

    @classmethod
    def _sub(cls, a, b):
        return [(x - y) % cls.Q for x, y in zip(a, b)]

    # --- sampling
    @classmethod
    def _uniform(cls, rho: bytes, i: int, j: int) -> List[int]:
        xof = hashlib.shake_256(rho + bytes([i, j]))
        length = cls.N * 4
        stream = xof.digest(length)
        out: List[int] = []
        pos = 0
        while len(out) < cls.N:
            if pos + 2 > len(stream):
                length *= 2
                stream = xof.digest(length)      # SHAKE prefix property: same stream, longer
            v = (stream[pos] | (stream[pos + 1] << 8)) & 0x0FFF
            pos += 2
            if v < cls.Q:
                out.append(v)
        return out

    @classmethod
    def _cbd(cls, seed: bytes, nonce: int, eta: int) -> List[int]:
        buf = hashlib.shake_256(seed + bytes([nonce])).digest((cls.N * 2 * eta + 7) // 8)
        bits = int.from_bytes(buf, "little")
        poly, mask = [], (1 << eta) - 1
        for i in range(cls.N):
            chunk = bits >> (2 * eta * i)
            a = bin(chunk & mask).count("1")
            b = bin((chunk >> eta) & mask).count("1")
            poly.append((a - b) % cls.Q)
        return poly

    # --- (de)serialisation
    @classmethod
    def _pack(cls, polys: List[List[int]]) -> bytes:
        return b"".join(struct.pack(f">{cls.N}H", *p) for p in polys)

    @classmethod
    def _unpack(cls, raw: bytes, count: int) -> List[List[int]]:
        if len(raw) != count * cls.POLY_BYTES:
            raise RatchetDesyncError("Bad polynomial vector length.")
        out = []
        for i in range(count):
            p = list(struct.unpack(f">{cls.N}H", raw[i * cls.POLY_BYTES:(i + 1) * cls.POLY_BYTES]))
            if any(c >= cls.Q for c in p):
                raise RatchetDesyncError("Coefficient out of range.")
            out.append(p)
        return out

    @classmethod
    def _matrix(cls, rho: bytes):
        return [[cls._uniform(rho, i, j) for j in range(cls.K)] for i in range(cls.K)]

    # --- CPA layer
    @classmethod
    def _cpa_enc(cls, pk: bytes, m: bytes, coins: bytes) -> bytes:
        rho, t = pk[:32], cls._unpack(pk[32:], cls.K)
        A = cls._matrix(rho)
        r = [cls._cbd(coins, i, cls.ETA1) for i in range(cls.K)]
        e1 = [cls._cbd(coins, cls.K + i, cls.ETA2) for i in range(cls.K)]
        e2 = cls._cbd(coins, 2 * cls.K, cls.ETA2)
        half = (cls.Q + 1) // 2
        mp = [half if (m[i >> 3] >> (i & 7)) & 1 else 0 for i in range(cls.N)]
        u = []
        for i in range(cls.K):
            acc = [0] * cls.N
            for j in range(cls.K):
                acc = cls._add(acc, cls._mul(A[j][i], r[j]))
            u.append(cls._add(acc, e1[i]))
        v = [0] * cls.N
        for i in range(cls.K):
            v = cls._add(v, cls._mul(t[i], r[i]))
        v = cls._add(cls._add(v, e2), mp)
        return cls._pack(u) + cls._pack([v])

    @classmethod
    def _cpa_dec(cls, s_raw: bytes, ct: bytes) -> bytes:
        s = cls._unpack(s_raw, cls.K)
        u = cls._unpack(ct[:cls.VEC_BYTES], cls.K)
        v = cls._unpack(ct[cls.VEC_BYTES:], 1)[0]
        su = [0] * cls.N
        for i in range(cls.K):
            su = cls._add(su, cls._mul(s[i], u[i]))
        diff = cls._sub(v, su)
        q4, q34 = cls.Q // 4, (3 * cls.Q) // 4
        m = bytearray(32)
        for i, c in enumerate(diff):
            m[i >> 3] |= int(q4 <= c <= q34) << (i & 7)
        return bytes(m)

    # --- public API
    @classmethod
    def keygen(cls) -> Tuple[bytes, bytes]:
        d, z = os.urandom(32), os.urandom(32)
        g = hashlib.shake_256(b"KEYGEN" + d).digest(64)
        rho, sigma = g[:32], g[32:]
        A = cls._matrix(rho)
        s = [cls._cbd(sigma, i, cls.ETA1) for i in range(cls.K)]
        e = [cls._cbd(sigma, cls.K + i, cls.ETA1) for i in range(cls.K)]
        t = []
        for i in range(cls.K):
            acc = [0] * cls.N
            for j in range(cls.K):
                acc = cls._add(acc, cls._mul(A[i][j], s[j]))
            t.append(cls._add(acc, e[i]))
        pk = rho + cls._pack(t)
        return pk, cls._pack(s) + pk + z

    @classmethod
    def encapsulate(cls, pk: bytes) -> Tuple[bytes, bytes]:
        if len(pk) != cls.PUBLIC_KEY_BYTES:
            raise RatchetDesyncError("Bad KEM public key length.")
        cls._unpack(pk[32:], cls.K)                     # range check
        m = os.urandom(32)
        coins = _b2(m + _b2(pk), person=b"MLWE_COINS_V8")
        ct = cls._cpa_enc(pk, m, coins)
        return ct, _b2(m + _b2(ct), person=b"MLWE_SS_V8")

    @classmethod
    def decapsulate(cls, sk: bytes, ct: bytes) -> bytes:
        if len(sk) != cls.SECRET_KEY_BYTES or len(ct) != cls.CIPHERTEXT_BYTES:
            raise RatchetDesyncError("Bad KEM key or ciphertext length.")
        s_raw, pk, z = sk[:cls.VEC_BYTES], sk[cls.VEC_BYTES:-32], sk[-32:]
        cls._unpack(ct[:cls.VEC_BYTES], cls.K)          # public-structure range checks
        cls._unpack(ct[cls.VEC_BYTES:], 1)
        m = cls._cpa_dec(s_raw, ct)
        ct2 = cls._cpa_enc(pk, m, _b2(m + _b2(pk), person=b"MLWE_COINS_V8"))
        ok = hmac.compare_digest(ct, ct2)
        good = _b2(m + _b2(ct), person=b"MLWE_SS_V8")
        bad = _b2(z + _b2(ct), person=b"MLWE_REJ_V8")
        mask = -int(ok)                                  # all-ones if ok
        return bytes((g & mask) | (b & ~mask & 0xFF) for g, b in zip(good, bad))


# ----------------------------------------------------------------------------- session

class SessionRole(Enum):
    INITIATOR = "initiator"
    RESPONDER = "responder"


class CLSC256Session:
    """
    Full-duplex AEAD session.

    Wire format:
      [1B flags][8B seq][16B nonce][16B key_commit]
      [if flags==1: 8B target_kem_fp || 1056B new_kem_pk || 1536B kem_ct]
      [ciphertext, multiple of 64B][32B sponge_tag][32B outer_mac]

    Rules you must follow:
      * a session object is one endpoint; both endpoints are created from the same root key
        with opposite roles;
      * packets that carry a PQ ratchet step (flags==1) must not be lost (use a reliable transport
        or retransmit them); ordinary packets may be lost or reordered within MAX_SKIP.
    """

    PROTOCOL_ID = b"CLSC-256-AEAD-V8"
    BLOCK_SIZE = 64
    MAX_SKIP = 64
    MAX_STORED_SKIPPED = 256
    FLAG_SYM, FLAG_PQ = 0x00, 0x01
    PQ_BODY = 8 + ModuleLWEKEM.PUBLIC_KEY_BYTES + ModuleLWEKEM.CIPHERTEXT_BYTES
    HEADER_BASE = 1 + 8 + 16 + 16

    def __init__(self, root_key: bytes, role: SessionRole,
                 peer_kem_public_key: Optional[bytes] = None):
        if len(root_key) != 32:
            raise ValueError("root_key must be exactly 32 bytes.")
        i2r, r2i = b"INIT_TO_RESP_V8", b"RESP_TO_INIT_V8"
        send_l, recv_l = (i2r, r2i) if role == SessionRole.INITIATOR else (r2i, i2r)
        self.role = role
        self._send_chain = bytearray(_b2(send_l, key=root_key, person=b"CHAIN_V8"))
        self._recv_chain = bytearray(_b2(recv_l, key=root_key, person=b"CHAIN_V8"))
        self.send_seq = 1
        self.recv_expected_seq = 1
        self._skipped: Dict[int, bytearray] = {}
        pk, sk = ModuleLWEKEM.keygen()
        self._local_kem_pk = pk
        self._kem_sks: List[Tuple[bytes, bytes]] = [(self._fp(pk), sk)]   # newest first, max 2
        self._peer_kem_pk: Optional[bytes] = None
        self._pq_pending = False
        if peer_kem_public_key is not None:
            self.set_peer_kem_public_key(peer_kem_public_key)

    # --- helpers
    @staticmethod
    def _fp(pk: bytes) -> bytes:
        return _b2(pk, size=8, person=b"KEMFP_V8")

    @property
    def local_kem_public_key(self) -> bytes:
        return self._local_kem_pk

    def set_peer_kem_public_key(self, peer_pk: bytes) -> None:
        """Send your KEM public key to the peer over an authenticated channel."""
        if len(peer_pk) != ModuleLWEKEM.PUBLIC_KEY_BYTES:
            raise RatchetDesyncError("Bad peer KEM public key length.")
        self._peer_kem_pk = peer_pk
        self._pq_pending = True

    @staticmethod
    def _chain_step(chain: bytes, seq: int) -> Tuple[bytearray, bytearray]:
        ctx = struct.pack(">Q", seq)
        mk = bytearray(_b2(b"MK" + ctx, key=bytes(chain), person=b"MSGKEY_V8"))
        nxt = bytearray(_b2(b"CK" + ctx, key=bytes(chain), person=b"NEXTCHAIN_V8"))
        return mk, nxt

    @staticmethod
    def _pq_mix(chain: bytes, ss: bytes) -> bytearray:
        # one function for BOTH directions (v7 used two different labels and never matched)
        return bytearray(_b2(b"PQ_MIX" + ss, key=bytes(chain), person=b"PQMIX_V8"))

    @classmethod
    def _message_keys(cls, mk: bytes, nonce: bytes, seq: int):
        ctx = cls.PROTOCOL_ID + nonce + struct.pack(">Q", seq)
        enc = _b2(ctx, key=bytes(mk), person=b"ENC_V8")
        mac = _b2(ctx, key=bytes(mk), person=b"MAC_V8")
        commit = _b2(enc + mac, size=16, person=b"KCM_V8")
        return bytearray(enc), bytearray(mac), commit

    @staticmethod
    def _absorb_aad_header(sp: SpongeARX512, aad: bytes, header: bytes) -> None:
        framed = struct.pack(">II", len(aad), len(header)) + aad + header
        pad = (32 - len(framed) % 32) or 32
        framed += b"\x80" + b"\x00" * (pad - 1)
        for off in range(0, len(framed), 32):
            sp.absorb_block(framed[off:off + 32], 0x02)

    def _outer_mac(self, mac_key: bytes, aad: bytes, header: bytes, ct: bytes, tag: bytes) -> bytes:
        data = (self.PROTOCOL_ID + struct.pack(">QQ", len(aad), len(header))
                + aad + header + ct + tag)
        return _b2(data, key=bytes(mac_key), person=b"OMAC_V8")

    # --- encrypt
    def encrypt(self, plaintext: bytes, aad: bytes = b"", trigger_pq_ratchet: bool = False) -> bytes:
        seq = self.send_seq
        chain = bytearray(self._send_chain)
        flags, pq_payload, new_kem = self.FLAG_SYM, b"", None
        if (trigger_pq_ratchet or self._pq_pending) and self._peer_kem_pk is not None:
            kem_ct, ss = ModuleLWEKEM.encapsulate(self._peer_kem_pk)
            new_pk, new_sk = ModuleLWEKEM.keygen()
            chain = self._pq_mix(chain, ss)
            flags = self.FLAG_PQ
            pq_payload = self._fp(self._peer_kem_pk) + new_pk + kem_ct
            new_kem = (new_pk, new_sk)

        mk, next_chain = self._chain_step(chain, seq)
        # Hedged synthetic nonce: random AND bound to the message. If the RNG repeats, different
        # messages still get different keys (no keystream reuse, no prefix leak).
        nonce = _b2(os.urandom(16) + struct.pack(">QQ", len(aad), len(plaintext)) + aad + plaintext,
                    key=bytes(mk), size=16, person=b"NONCE_V8")
        enc_key, mac_key, commit = self._message_keys(mk, nonce, seq)
        header = struct.pack(">BQ", flags, seq) + nonce + commit + pq_payload
        sp = SpongeARX512(bytes(enc_key), nonce, seq)
        try:
            self._absorb_aad_header(sp, aad, header)
            padded = pad_iso7816(plaintext, self.BLOCK_SIZE)
            ct = bytearray()
            for off in range(0, len(padded), 32):
                ks = sp.squeeze_rate()
                blk = bytes(p ^ k for p, k in zip(padded[off:off + 32], ks))
                sp.absorb_block(blk, 0x04)
                ct += blk
            tag = sp.finalize_tag()
            mac = self._outer_mac(mac_key, aad, header, bytes(ct), tag)
        finally:
            zeroize(enc_key); zeroize(mac_key); zeroize(mk); sp.destroy()

        # commit state only after everything succeeded
        zeroize(self._send_chain)
        self._send_chain = next_chain
        self.send_seq += 1
        if new_kem:
            self._local_kem_pk = new_kem[0]
            self._kem_sks = [(self._fp(new_kem[0]), new_kem[1])] + self._kem_sks[:1]
            self._pq_pending = False
        return header + bytes(ct) + tag + mac

    # --- decrypt
    def _open(self, mk: bytes, received_commit: bytes, nonce: bytes, seq: int, aad: bytes,
              header: bytes, ct: bytes, tag: bytes, mac: bytes) -> bytes:
        enc_key, mac_key, expected_commit = self._message_keys(mk, nonce, seq)
        sp = None
        try:
            if not hmac.compare_digest(received_commit, expected_commit):
                raise AuthenticationError("Key commitment check failed.")
            if not hmac.compare_digest(mac, self._outer_mac(mac_key, aad, header, ct, tag)):
                raise AuthenticationError("Outer MAC check failed.")
            sp = SpongeARX512(bytes(enc_key), nonce, seq)
            self._absorb_aad_header(sp, aad, header)
            out = bytearray()
            for off in range(0, len(ct), 32):
                ks = sp.squeeze_rate()
                blk = ct[off:off + 32]
                sp.absorb_block(blk, 0x04)
                out += bytes(c ^ k for c, k in zip(blk, ks))
            if not hmac.compare_digest(tag, sp.finalize_tag()):
                raise AuthenticationError("Sponge tag check failed.")
            return unpad_iso7816_ct(bytes(out), self.BLOCK_SIZE)
        finally:
            zeroize(enc_key); zeroize(mac_key)
            if sp:
                sp.destroy()

    def decrypt(self, packet: bytes, aad: bytes = b"") -> bytes:
        """Authenticates first; session state changes only if the packet is fully valid."""
        if len(packet) < self.HEADER_BASE + 64 + 64:
            raise ValueError("Packet too short.")
        flags, seq = struct.unpack(">BQ", packet[:9])
        nonce, commit = packet[9:25], packet[25:41]
        header_end = self.HEADER_BASE
        fp = new_pk = kem_ct = None
        if flags == self.FLAG_PQ:
            header_end += self.PQ_BODY
            if len(packet) < header_end + 64 + 64:
                raise RatchetDesyncError("Truncated PQ header.")
            b = self.HEADER_BASE
            fp = packet[b:b + 8]
            new_pk = packet[b + 8:b + 8 + ModuleLWEKEM.PUBLIC_KEY_BYTES]
            kem_ct = packet[b + 8 + ModuleLWEKEM.PUBLIC_KEY_BYTES:header_end]
        elif flags != self.FLAG_SYM:
            raise RatchetDesyncError("Unknown flags.")
        header, ct = packet[:header_end], packet[header_end:-64]
        tag, mac = packet[-64:-32], packet[-32:]
        if not ct or len(ct) % self.BLOCK_SIZE:
            raise ValueError("Bad ciphertext length.")

        # (a) delayed packet whose key we already stored. A failed attempt does NOT delete the key.
        if seq in self._skipped:
            mk = self._skipped[seq]
            pt = self._open(bytes(mk), commit, nonce, seq, aad, header, ct, tag, mac)
            zeroize(mk)
            del self._skipped[seq]
            return pt

        if seq < self.recv_expected_seq:
            raise ReplayAttackError("Replay or stale sequence number.")
        if seq - self.recv_expected_seq > self.MAX_SKIP:
            raise ReplayAttackError("Sequence jump exceeds MAX_SKIP.")
        if flags == self.FLAG_PQ and seq != self.recv_expected_seq:
            raise RatchetDesyncError("PQ ratchet packet must arrive in order.")

        chain = bytearray(self._recv_chain)
        if flags == self.FLAG_PQ:
            sk = next((s for f, s in self._kem_sks if hmac.compare_digest(f, fp)), None)
            if sk is None:
                raise RatchetDesyncError("PQ packet targets an unknown KEM key.")
            chain = self._pq_mix(chain, ModuleLWEKEM.decapsulate(sk, kem_ct))

        staged: Dict[int, bytearray] = {}
        for s in range(self.recv_expected_seq, seq):
            staged[s], chain = self._chain_step(chain, s)
        mk, next_chain = self._chain_step(chain, seq)
        try:
            pt = self._open(bytes(mk), commit, nonce, seq, aad, header, ct, tag, mac)
        except Exception:
            for v in staged.values():
                zeroize(v)
            zeroize(next_chain)
            raise
        finally:
            zeroize(mk)

        zeroize(self._recv_chain)
        self._recv_chain = next_chain
        self.recv_expected_seq = seq + 1
        self._skipped.update(staged)
        while len(self._skipped) > self.MAX_STORED_SKIPPED:
            old = min(self._skipped)
            zeroize(self._skipped.pop(old))
        if flags == self.FLAG_PQ:
            self._peer_kem_pk = new_pk
            self._pq_pending = True
        return pt

    def close(self) -> None:
        zeroize(self._send_chain)
        zeroize(self._recv_chain)
        for v in self._skipped.values():
            zeroize(v)
        self._skipped.clear()
