"""Diagnostic end-to-end throughput benchmark for CLSC and two standard AEAD APIs.

Run from the project root:
    pip install -e '.[audit]'
    PYTHONPATH=src python audit/audit_v8.py

This is not a security comparison and not a like-for-like protocol benchmark: CLSC includes
per-message key derivation, a custom sponge, padding, and session state; the AES-GCM and
ChaCha20-Poly1305 cases use their library AEAD APIs with a simple counter nonce. Results are
machine-, Python-, and library-dependent. The script reports medians, not security claims.
"""
from __future__ import annotations

import os
import platform
import statistics
import time

from cryptography import __version__ as cryptography_version
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from clsc256 import CLSC256Session, SessionRole


class Channel:
    def __init__(self, kind: str, key: bytes, role: SessionRole):
        self.kind = kind
        self.counter = 0
        if kind == "AES-256-GCM":
            self.aead = AESGCM(key)
        elif kind == "ChaCha20-Poly1305":
            self.aead = ChaCha20Poly1305(key)
        elif kind == "CLSC-256 v8":
            self.session = CLSC256Session(key, role)
        else:
            raise ValueError(kind)

    def encrypt(self, plaintext: bytes) -> bytes:
        if self.kind == "CLSC-256 v8":
            return self.session.encrypt(plaintext)
        self.counter += 1
        nonce = self.counter.to_bytes(12, "big")
        return nonce + self.aead.encrypt(nonce, plaintext, None)

    def decrypt(self, packet: bytes) -> bytes:
        if self.kind == "CLSC-256 v8":
            return self.session.decrypt(packet)
        return self.aead.decrypt(packet[:12], packet[12:], None)


def make_pair(kind: str) -> tuple[Channel, Channel]:
    key = os.urandom(32)
    return (Channel(kind, key, SessionRole.INITIATOR),
            Channel(kind, key, SessionRole.RESPONDER))


def measure(kind: str, payload: bytes, count: int) -> float:
    sender, receiver = make_pair(kind)
    start = time.perf_counter_ns()
    for _ in range(count):
        packet = sender.encrypt(payload)
        recovered = receiver.decrypt(packet)
        if recovered != payload:
            raise RuntimeError(f"Round-trip mismatch for {kind}")
    elapsed = (time.perf_counter_ns() - start) / 1e9
    return (2 * len(payload) * count) / elapsed / (1024 * 1024)


def main() -> None:
    kinds = ("AES-256-GCM", "ChaCha20-Poly1305", "CLSC-256 v8")
    cases = ((64, 64), (1024, 32), (16384, 8), (65536, 2))
    print(f"Python: {platform.python_version()} | cryptography: {cryptography_version}")
    print("Median end-to-end throughput (MiB/s; encrypt + decrypt)")
    print("payload_bytes,messages_per_sample," + ",".join(kinds))
    for size, count in cases:
        payload = os.urandom(size)
        # One untimed warm-up per implementation; independent fresh sessions for each sample.
        for kind in kinds:
            measure(kind, payload, 1)
        medians = []
        for kind in kinds:
            values = [measure(kind, payload, count) for _ in range(3)]
            medians.append(f"{statistics.median(values):.3f}")
        print(f"{size},{count}," + ",".join(medians))
    print("NOTE: different protocol semantics and implementation layers; do not interpret as a fair primitive ranking.")


if __name__ == "__main__":
    main()
