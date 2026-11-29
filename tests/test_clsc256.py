import os
import unittest
from clsc256 import (
    AuthenticationError,
    CLSCRatchetSession,
    ReplayAttackError,
    gf_inv_ct,
    gf_mul_ct,
)


class TestCLSC256(unittest.TestCase):
    def test_gf256_inversion(self):
        for a in range(1, 256):
            inv = gf_inv_ct(a)
            self.assertEqual(gf_mul_ct(a, inv), 1)

    def test_ratchet_roundtrip(self):
        secret = os.urandom(32)
        alice = CLSCRatchetSession(secret)
        bob = CLSCRatchetSession(secret)

        for i in range(10):
            msg = f"Message #{i}".encode("utf-8")
            pkt = alice.encrypt(msg, aad=b"meta")
            self.assertEqual(bob.decrypt(pkt, aad=b"meta"), msg)

    def test_tamper_detection(self):
        secret = os.urandom(32)
        alice = CLSCRatchetSession(secret)
        bob = CLSCRatchetSession(secret)

        pkt = bytearray(alice.encrypt(b"Top Secret"))
        pkt[50] ^= 0xFF
        with self.assertRaises(AuthenticationError):
            bob.decrypt(bytes(pkt))
            
    def test_replay_protection(self):
        secret = os.urandom(32)
        alice = CLSCRatchetSession(secret)
        bob = CLSCRatchetSession(secret)

        pkt = alice.encrypt(b"Once")
        self.assertEqual(bob.decrypt(pkt), b"Once")
        with self.assertRaises(ReplayAttackError):
            bob.decrypt(pkt)


if __name__ == "__main__":
    unittest.main()