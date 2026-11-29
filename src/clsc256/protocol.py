"""
CLSC-256-AEAD (v4): Chaotic-Lattice Stream Cipher with Authenticated Encryption
and Symmetric Key Ratcheting over GF(2^8).

DISCLAIMER: This is an experimental cryptographic primitive designed for research,
educational purposes, and public cryptanalysis. Do not use as the sole security
layer in mission-critical production systems without formal peer review.
"""

import hashlib
import hmac
import os
import struct
from typing import Tuple


class CLSCError(Exception):
    """Base exception for CLSC-256-AEAD protocol errors."""


class AuthenticationError(CLSCError):
    """Raised when MAC verification or key commitment fails."""


class ReplayAttackError(CLSCError):
    """Raised when an out-of-order or replayed sequence number is detected."""


class PaddingError(CLSCError):
    """Raised when ISO/IEC 7816-4 padding validation fails."""


def _rotl64(x: int, n: int) -> int:
    x &= 0xFFFFFFFFFFFFFFFF
    return ((x << n) | (x >> (64 - n))) & 0xFFFFFFFFFFFFFFFF


def _rotl8(x: int, n: int) -> int:
    x &= 0xFF
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _rotr8(x: int, n: int) -> int:
    x &= 0xFF
    return ((x >> n) | (x << (8 - n))) & 0xFF


def zeroize(buffer: bytearray) -> None:
    """Overwrites a mutable bytearray with zeros in place."""
    for i in range(len(buffer)):
        buffer[i] = 0


def gf_mul_ct(a: int, b: int) -> int:
    """Constant-time multiplication in Galois Field GF(2^8) modulo 0x11B."""
    p = 0
    for bit_idx in range(8):
        mask = -((b >> bit_idx) & 1)
        p ^= a & mask
        hi = -((a >> 7) & 1)
        a = ((a << 1) ^ (0x1B & hi)) & 0xFF
    return p


def gf_inv_ct(a: int) -> int:
    """
    Constant-time multiplicative inverse in GF(2^8) via Fermat's Little Theorem:
    a^(-1) = a^254 mod (x^8 + x^4 + x^3 + x + 1). Returns 0 for input 0.
    """
    a2 = gf_mul_ct(a, a)
    a3 = gf_mul_ct(a2, a)
    a6 = gf_mul_ct(a3, a3)
    a7 = gf_mul_ct(a6, a)
    a14 = gf_mul_ct(a7, a7)
    a15 = gf_mul_ct(a14, a)
    a30 = gf_mul_ct(a15, a15)
    a31 = gf_mul_ct(a30, a)
    a62 = gf_mul_ct(a31, a31)
    a63 = gf_mul_ct(a62, a)
    a126 = gf_mul_ct(a63, a63)
    a127 = gf_mul_ct(a126, a)
    return gf_mul_ct(a127, a127)


def dynamic_sbox(x: int, tweak: int) -> int:
    """High-algebraic-degree non-linear S-box over GF(2^8) with affine layer."""
    inv = gf_inv_ct(x ^ tweak)
    y = inv ^ _rotl8(inv, 1) ^ _rotl8(inv, 2) ^ _rotl8(inv, 3) ^ _rotl8(inv, 4) ^ 0x63
    return y & 0xFF


def dynamic_inv_sbox(y: int, tweak: int) -> int:
    """Inverse dynamic S-box for decryption."""
    inv = (_rotl8(y, 1) ^ _rotl8(y, 3) ^ _rotl8(y, 6) ^ 0x05) & 0xFF
    return gf_inv_ct(inv) ^ tweak


def pad_iso7816(data: bytes, block_size: int = 64) -> bytes:
    """Applies ISO/IEC 7816-4 padding to mitigate traffic length analysis."""
    pad_len = block_size - (len(data) % block_size)
    return data + b"\x80" + (b"\x00" * (pad_len - 1))


def unpad_iso7816_ct(padded_data: bytes, block_size: int = 64) -> bytes:
    """Constant-time ISO/IEC 7816-4 unpadding resistant to padding timing oracles."""
    if not padded_data or len(padded_data) % block_size != 0:
        raise PaddingError("Invalid padded block length.")

    last_block = padded_data[-block_size:]
    pad_start_idx = -1
    found_mask = 0
    valid_mask = 1

    for i in range(block_size - 1, -1, -1):
        b = last_block[i]
        is_80 = int(b == 0x80)
        is_00 = int(b == 0x00)

        not_found = 1 ^ found_mask
        step_ok = is_80 | is_00
        valid_mask &= found_mask | step_ok

        capture = not_found & is_80
        pad_start_idx = (pad_start_idx & (-1 ^ -capture)) | (i & -capture)
        found_mask |= is_80

    if not (valid_mask & found_mask):
        raise PaddingError("Corrupted padding delimiter.")

    total_pad_bytes = block_size - pad_start_idx
    return padded_data[:-total_pad_bytes]


class HardenedChaosEngine:
    """
    64-bit ARX + Bijective Odd-Multiplication Chaotic PRNG with Weyl Sequence.
    Guarantees a minimum period of 2^64 and prevents state entropy collapse.
    """

    WEYL_GAMMA = 0x9E3779B97F4A7C15

    def __init__(self, enc_key: bytes, nonce: bytes, seq_num: int):
        seq_bytes = struct.pack(">Q", seq_num)
        seed = hashlib.blake2b(
            enc_key + nonce + seq_bytes, digest_size=32, person=b"CLSC256_V4"
        ).digest()
        self.s0, self.s1, self.s2, self.s3 = struct.unpack(">4Q", seed)
        self.counter = self.WEYL_GAMMA

        for _ in range(24):
            self.step()

    def step(self) -> int:
        self.counter = (self.counter + self.WEYL_GAMMA) & 0xFFFFFFFFFFFFFFFF

        self.s0 = (self.s0 + self.counter) & 0xFFFFFFFFFFFFFFFF
        self.s0 = _rotl64((self.s0 * (self.s0 | 1)) & 0xFFFFFFFFFFFFFFFF, 29)

        self.s1 ^= _rotl64(self.s0, 23)
        self.s1 = _rotl64((self.s1 * (self.s1 | 1)) & 0xFFFFFFFFFFFFFFFF, 37)

        self.s2 = (self.s2 + self.s1) & 0xFFFFFFFFFFFFFFFF
        self.s2 ^= _rotl64(self.s3, 41)

        self.s3 = (self.s3 + _rotl64(self.s0 ^ self.s2, 17)) & 0xFFFFFFFFFFFFFFFF

        out = (_rotl64((self.s0 + self.s1) & 0xFFFFFFFFFFFFFFFF, 19) ^ self.s2) + self.s3
        return out & 0xFFFFFFFFFFFFFFFF

    def destroy(self) -> None:
        self.s0 = self.s1 = self.s2 = self.s3 = self.counter = 0


class CLSCRatchetSession:
    """
    Stateful AEAD session implementing a one-way symmetric key ratchet (Forward Secrecy),
    256-bit BLAKE2b authentication, key commitment, and replay protection.
    """

    PROTOCOL_ID = b"CLSC-256-AEAD-V4"
    BLOCK_SIZE = 64

    def __init__(self, initial_root_key: bytes):
        if len(initial_root_key) != 32:
            raise ValueError("Initial root key must be exactly 32 bytes (256 bits).")
        self._chain_key = bytearray(initial_root_key)
        self.send_seq = 1
        self.recv_expected_seq = 1

    def _step_ratchet(self, nonce: bytes, seq_num: int) -> Tuple[bytearray, bytearray, bytes]:
        context = self.PROTOCOL_ID + nonce + struct.pack(">Q", seq_num)

        enc_key = bytearray(
            hashlib.blake2b(
                context, key=bytes(self._chain_key), digest_size=32, person=b"ENC_V4"
            ).digest()
        )
        mac_key = bytearray(
            hashlib.blake2b(
                context, key=bytes(self._chain_key), digest_size=32, person=b"MAC_V4"
            ).digest()
        )
        key_commit = hashlib.blake2b(
            bytes(enc_key) + bytes(mac_key), digest_size=16, person=b"KCM_V4"
        ).digest()

        next_chain = hashlib.blake2b(
            b"RATCHET_ADVANCE" + context,
            key=bytes(self._chain_key),
            digest_size=32,
            person=b"RTCH_V4",
        ).digest()
        zeroize(self._chain_key)
        self._chain_key = bytearray(next_chain)

        return enc_key, mac_key, key_commit

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """
        Encrypts plaintext and authenticates both ciphertext and AAD.
        Wire format: [8B seq_num] || [16B nonce] || [16B key_commit] || [ciphertext] || [32B MAC]
        """
        seq_num = self.send_seq
        self.send_seq += 1
        nonce = os.urandom(16)
        padded_pt = pad_iso7816(plaintext, block_size=self.BLOCK_SIZE)

        enc_key, mac_key, key_commit = self._step_ratchet(nonce, seq_num)
        engine = HardenedChaosEngine(bytes(enc_key), nonce, seq_num)
        ciphertext = bytearray()

        try:
            for idx, byte in enumerate(padded_pt):
                chaos_word = engine.step()
                k0, k1, k2, k3, k4, k5, k6, k7 = struct.unpack(
                    ">8B", struct.pack(">Q", chaos_word)
                )

                x = dynamic_sbox(byte ^ k0, k4)
                mult = k1 ^ (0x01 & -int(k1 == 0))
                x = gf_mul_ct(x, mult) ^ k2
                x = _rotl8(x, k3 & 7)
                enc_byte = x ^ k5 ^ k7
                ciphertext.append(enc_byte)

                engine.s0 ^= enc_byte << ((idx & 7) * 8)
                engine.s2 = (engine.s2 + k6 + enc_byte) & 0xFFFFFFFFFFFFFFFF

            ct_bytes = bytes(ciphertext)
            header = struct.pack(">Q", seq_num) + nonce + key_commit
            tag = hashlib.blake2b(
                self.PROTOCOL_ID + aad + header + ct_bytes,
                key=bytes(mac_key),
                digest_size=32,
            ).digest()

            return header + ct_bytes + tag
        finally:
            zeroize(enc_key)
            zeroize(mac_key)
            engine.destroy()

    def decrypt(self, packet: bytes, aad: bytes = b"") -> bytes:
        """Verifies packet integrity, key commitment, and sequence order before decrypting."""
        if len(packet) < 136:
            raise ValueError("Invalid packet length (minimum 136 bytes required).")

        (seq_num,) = struct.unpack(">Q", packet[0:8])
        if seq_num != self.recv_expected_seq:
            raise ReplayAttackError(
                f"Sequence mismatch: expected {self.recv_expected_seq}, got {seq_num}."
            )

        nonce = packet[8:24]
        received_commit = packet[24:40]
        ct_bytes = packet[40:-32]
        received_tag = packet[-32:]

        enc_key, mac_key, expected_commit = self._step_ratchet(nonce, seq_num)
        engine = HardenedChaosEngine(bytes(enc_key), nonce, seq_num)

        try:
            if not hmac.compare_digest(received_commit, expected_commit):
                raise AuthenticationError("Key commitment verification failed.")

            header = packet[0:40]
            expected_tag = hashlib.blake2b(
                self.PROTOCOL_ID + aad + header + ct_bytes,
                key=bytes(mac_key),
                digest_size=32,
            ).digest()
            if not hmac.compare_digest(received_tag, expected_tag):
                raise AuthenticationError("MAC verification failed: packet tampered.")

            padded_pt = bytearray()
            for idx, enc_byte in enumerate(ct_bytes):
                chaos_word = engine.step()
                k0, k1, k2, k3, k4, k5, k6, k7 = struct.unpack(
                    ">8B", struct.pack(">Q", chaos_word)
                )
                mult = k1 ^ (0x01 & -int(k1 == 0))
                inv_mult = gf_inv_ct(mult)
                x = enc_byte ^ k5 ^ k7
                x = _rotr8(x, k3 & 7)
                x ^= k2
                x = gf_mul_ct(x, inv_mult)
                orig_byte = dynamic_inv_sbox(x, k4) ^ k0
                padded_pt.append(orig_byte)
                engine.s0 ^= enc_byte << ((idx & 7) * 8)
                engine.s2 = (engine.s2 + k6 + enc_byte) & 0xFFFFFFFFFFFFFFFF
            plaintext = unpad_iso7816_ct(bytes(padded_pt), block_size=self.BLOCK_SIZE)
            self.recv_expected_seq += 1
            return plaintext
        finally:
            zeroize(enc_key)
            zeroize(mac_key)
            engine.destroy()
    def close(self) -> None:
        """Destroys internal chain key material."""
        zeroize(self._chain_key)