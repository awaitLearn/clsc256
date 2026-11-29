import os
import unittest
from unittest import mock

from clsc256 import (AuthenticationError, CLSC256Session, ModuleLWEKEM, RatchetDesyncError,
                     ReplayAttackError, SessionRole)
from clsc256.protocol import SpongeARX512

I, R = SessionRole.INITIATOR, SessionRole.RESPONDER


def pair(pq=False):
    k = os.urandom(32)
    a, b = CLSC256Session(k, I), CLSC256Session(k, R)
    if pq:
        a.set_peer_kem_public_key(b.local_kem_public_key)
        b.set_peer_kem_public_key(a.local_kem_public_key)
    return a, b


def fails(session, pkt, aad=b""):
    try:
        session.decrypt(pkt, aad)
        return False
    except Exception:
        return True


class TestRingArithmetic(unittest.TestCase):
    def test_negacyclic_product_matches_reference(self):
        n, q = ModuleLWEKEM.N, ModuleLWEKEM.Q
        for _ in range(20):
            a = [int.from_bytes(os.urandom(2), "big") % q for _ in range(n)]
            b = [int.from_bytes(os.urandom(2), "big") % q for _ in range(n)]
            expected = [0] * n
            for i, ai in enumerate(a):
                for j, bj in enumerate(b):
                    k = i + j
                    if k < n:
                        expected[k] = (expected[k] + ai * bj) % q
                    else:
                        expected[k - n] = (expected[k - n] - ai * bj) % q
            self.assertEqual(ModuleLWEKEM._mul(a, b), expected)



class TestPermutationStructure(unittest.TestCase):
    def test_qr_is_bijective_on_random_64_bit_states(self):
        for _ in range(500):
            state = tuple(int.from_bytes(os.urandom(8), "big") for _ in range(4))
            self.assertEqual(SpongeARX512._qr_inverse(*SpongeARX512._qr(*state)), state)

    def test_permutation_inverse_for_round_counts(self):
        for rounds in (1, 2, 7, 12, 20, 31):
            for _ in range(20):
                sp = SpongeARX512(os.urandom(32), os.urandom(16), int.from_bytes(os.urandom(8), "big"))
                original = list(sp.s)
                sp.permute(rounds)
                sp.unpermute(rounds)
                self.assertEqual(sp.s, original)



class TestBasics(unittest.TestCase):
    def test_roundtrip_both_directions_and_sizes(self):
        a, b = pair()
        for n in (0, 1, 31, 32, 63, 64, 65, 1000):
            m = os.urandom(n)
            self.assertEqual(b.decrypt(a.encrypt(m, b"aad"), b"aad"), m)
            self.assertEqual(a.decrypt(b.encrypt(m, b"aad"), b"aad"), m)

    def test_tamper_every_region(self):
        a, b = pair()
        pkt = a.encrypt(b"top secret", b"aad")
        for pos in (0, 5, 12, 30, 45, len(pkt) - 40, len(pkt) - 5):
            bad = bytearray(pkt); bad[pos] ^= 1
            self.assertTrue(fails(b, bytes(bad), b"aad"), pos)
        self.assertTrue(fails(b, pkt, b"other-aad"))
        self.assertEqual(b.decrypt(pkt, b"aad"), b"top secret")     # original still fine

    def test_replay(self):
        a, b = pair()
        pkt = a.encrypt(b"once")
        b.decrypt(pkt)
        with self.assertRaises(ReplayAttackError):
            b.decrypt(pkt)

    def test_reflection_rejected(self):
        a, _ = pair()
        pkt = a.encrypt(b"pay mallory")
        k = os.urandom(32)
        a1, a2 = CLSC256Session(k, I), CLSC256Session(k, I)   # same role twice = misuse
        # a legit peer of `a1` is a RESPONDER; an initiator must never accept initiator traffic
        pkt = a1.encrypt(b"pay mallory")
        self.assertTrue(fails(a2, pkt))

    def test_wrong_key_rejected(self):
        a, _ = pair()
        _, other = pair()
        self.assertTrue(fails(other, a.encrypt(b"x")))


class TestV4V7Regressions(unittest.TestCase):
    def test_forged_packet_does_not_kill_session(self):          # v4 bug
        a, b = pair()
        pkts = [a.encrypt(b"m%d" % i) for i in range(4)]
        forged = bytearray(pkts[0]); forged[-1] ^= 1
        self.assertTrue(fails(b, bytes(forged)))
        self.assertEqual([b.decrypt(p) for p in pkts], [b"m0", b"m1", b"m2", b"m3"])

    def test_lost_packet_does_not_kill_session(self):            # v7 bug
        a, b = pair()
        p = [a.encrypt(b"m%d" % i) for i in range(5)]
        self.assertEqual(b.decrypt(p[0]), b"m0")
        self.assertEqual(b.decrypt(p[2]), b"m2")                 # p[1] lost / delayed
        self.assertEqual(b.decrypt(p[3]), b"m3")
        self.assertEqual(b.decrypt(p[1]), b"m1")                 # arrives late: still OK
        self.assertEqual(b.decrypt(p[4]), b"m4")

    def test_reorder(self):
        a, b = pair()
        p = [a.encrypt(b"m%d" % i) for i in range(4)]
        for i in (3, 1, 0, 2):
            self.assertEqual(b.decrypt(p[i]), b"m%d" % i)

    def test_forged_packet_cannot_destroy_delayed_key(self):     # v7 finally/del bug
        a, b = pair()
        p = [a.encrypt(b"m%d" % i) for i in range(3)]
        b.decrypt(p[0]); b.decrypt(p[2])
        forged = bytearray(p[1]); forged[-1] ^= 1
        self.assertTrue(fails(b, bytes(forged)))
        self.assertEqual(b.decrypt(p[1]), b"m1")

    def test_skip_limit(self):
        a, b = pair()
        pkts = [a.encrypt(b"x") for _ in range(CLSC256Session.MAX_SKIP + 3)]
        with self.assertRaises(ReplayAttackError):
            b.decrypt(pkts[-1])

    def test_rng_failure_no_prefix_leak(self):                   # v4/v7 nonce-reuse leak
        k = os.urandom(32)
        a1, a2 = CLSC256Session(k, I), CLSC256Session(k, I)
        fixed = os.urandom(16)
        with mock.patch("os.urandom", lambda n: fixed[:n]):
            c1 = a1.encrypt(b"A" * 64 + b"tail-one")
            c2 = a2.encrypt(b"A" * 64 + b"tail-two")
        x, y = c1[41:-64], c2[41:-64]
        self.assertTrue(all(x[i:i + 32] != y[i:i + 32] for i in range(0, len(x), 32)))

    def test_aad_length_framing(self):
        a, b = pair()
        pkt = a.encrypt(b"m", b"ab")
        self.assertTrue(fails(b, pkt, b"a"))
        self.assertTrue(fails(b, pkt, b"abc"))


class TestPQRatchet(unittest.TestCase):
    def test_pq_roundtrip_many_epochs(self):                      # v7 bug: never worked
        a, b = pair(pq=True)
        for i in range(4):
            self.assertEqual(b.decrypt(a.encrypt(b"a%d" % i)), b"a%d" % i)
            self.assertEqual(a.decrypt(b.encrypt(b"b%d" % i)), b"b%d" % i)

    def test_simultaneous_pq_steps(self):                         # v7 bug
        a, b = pair(pq=True)
        pa, pb = a.encrypt(b"from A"), b.encrypt(b"from B")
        self.assertEqual(b.decrypt(pa), b"from A")
        self.assertEqual(a.decrypt(pb), b"from B")
        self.assertEqual(b.decrypt(a.encrypt(b"next A")), b"next A")
        self.assertEqual(a.decrypt(b.encrypt(b"next B")), b"next B")

    def test_tampered_pq_packet_keeps_session(self):
        a, b = pair(pq=True)
        pkt = a.encrypt(b"first")
        bad = bytearray(pkt); bad[100] ^= 1
        self.assertTrue(fails(b, bytes(bad)))
        self.assertEqual(b.decrypt(pkt), b"first")

    def test_lost_pq_packet_stalls_but_recovers(self):
        a, b = pair(pq=True)
        p1 = a.encrypt(b"pq-step")                                # carries the PQ step
        p2 = a.encrypt(b"after")
        self.assertTrue(fails(b, p2))                             # cannot be read without p1
        self.assertEqual(b.decrypt(p1), b"pq-step")               # retransmitted p1 arrives
        self.assertEqual(b.decrypt(p2), b"after")                 # now p2 works again


class TestKEM(unittest.TestCase):
    def test_correctness(self):
        pk, sk = ModuleLWEKEM.keygen()
        for _ in range(10):
            ct, ss = ModuleLWEKEM.encapsulate(pk)
            self.assertEqual(ModuleLWEKEM.decapsulate(sk, ct), ss)

    def test_implicit_rejection(self):                           # v7: no FO
        pk, sk = ModuleLWEKEM.keygen()
        ct, ss = ModuleLWEKEM.encapsulate(pk)
        import struct
        bad = bytearray(ct)
        v = struct.unpack('>H', bad[1100:1102])[0]
        bad[1100:1102] = struct.pack('>H', (v + 700) % 3329)   # valid-range modification
        ss_bad = ModuleLWEKEM.decapsulate(sk, bytes(bad))       # must not raise
        self.assertNotEqual(ss_bad, ss)
        self.assertEqual(ss_bad, ModuleLWEKEM.decapsulate(sk, bytes(bad)))   # deterministic

    def test_malformed(self):
        pk, sk = ModuleLWEKEM.keygen()
        with self.assertRaises(RatchetDesyncError):
            ModuleLWEKEM.encapsulate(pk[:-1])
        with self.assertRaises(RatchetDesyncError):
            ModuleLWEKEM.decapsulate(sk, b"\x00" * 10)


if __name__ == "__main__":
    unittest.main()
