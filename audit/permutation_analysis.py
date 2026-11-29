"""Reproducible bit-diffusion experiment; not a cryptanalytic security test."""
from __future__ import annotations

import random
import statistics

from clsc256.protocol import SpongeARX512

MASK = (1 << 64) - 1


def hamming_words(a: list[int], b: list[int]) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def run(samples: int = 2000, seed: int = 0x434C5343) -> None:
    rng = random.Random(seed)
    print(f"SpongeARX512 bit-diffusion experiment; samples={samples}; seed={seed}")
    print("rounds,mean_changed_bits,min_changed_bits,max_changed_bits,mean_fraction")
    for rounds in (1, 2, 4, 8, 12, 20):
        distances = []
        for _ in range(samples):
            base = [rng.getrandbits(64) & MASK for _ in range(8)]
            changed = base.copy()
            word = rng.randrange(8)
            bit = rng.randrange(64)
            changed[word] ^= 1 << bit
            p0 = SpongeARX512.__new__(SpongeARX512)
            p1 = SpongeARX512.__new__(SpongeARX512)
            p0.s, p1.s = base, changed
            p0.permute(rounds)
            p1.permute(rounds)
            distances.append(hamming_words(p0.s, p1.s))
        mean = statistics.mean(distances)
        print(f"{rounds},{mean:.3f},{min(distances)},{max(distances)},{mean / 512:.6f}")


if __name__ == "__main__":
    run()
