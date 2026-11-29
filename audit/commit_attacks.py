"""Invisible Salamanders: one ciphertext-and-tag packet accepted under two different keys."""
import os, secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

# ================= AES-GCM =================
R = 0xE1 << 120
def gmul(x, y):
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1: z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z
def gpow(x, e):
    r = 1 << 127           # The multiplicative identity in GCM bit ordering
    for _ in range(e): r = gmul(r, x)
    return r
def ginv(x):              # x^(2^128-2)
    r, b, e = 1 << 127, x, (1 << 128) - 2
    while e:
        if e & 1: r = gmul(r, b)
        b = gmul(b, b); e >>= 1
    return r
def ecb(k, blk): 
    e = Cipher(algorithms.AES(k), modes.ECB()).encryptor(); return e.update(blk)+e.finalize()
i2b = lambda x: x.to_bytes(16,"big"); b2i = lambda b: int.from_bytes(b,"big")

def gcm_salamander(K1, K2, P1blk, P2blk, nonce):
    # C1 carries the plaintext meaning under K1; C2 carries it under K2; C3 aligns the tags.
    ks = lambda K,i: ecb(K, nonce + (i+1).to_bytes(4,"big"))     # Keystream block i (1-based).
    C1 = b2i(bytes(a^b for a,b in zip(P1blk, ks(K1,1))))
    C2 = b2i(bytes(a^b for a,b in zip(P2blk, ks(K2,2))))
    H1, H2 = b2i(ecb(K1,bytes(16))), b2i(ecb(K2,bytes(16)))
    E1, E2 = b2i(ecb(K1,nonce+b"\0\0\0\1")), b2i(ecb(K2,nonce+b"\0\0\0\1"))
    L = 3*16*8                                            # Ciphertext length in bits (AAD is empty).
    def partial(H,E): return E ^ gmul(C1,gpow(H,4)) ^ gmul(C2,gpow(H,3)) ^ gmul(L,H)
    rhs = partial(H1,E1) ^ partial(H2,E2)
    C3 = gmul(rhs, ginv(gpow(H1,2) ^ gpow(H2,2)))
    ct = i2b(C1)+i2b(C2)+i2b(C3)
    tag = i2b(partial(H1,E1) ^ gmul(C3,gpow(H1,2)))
    return ct+tag

# ================= ChaCha20-Poly1305 =================
p = (1<<130)-5
def cc_blocks(K, nonce, ctr):                       # Raw ChaCha20 keystream (RFC 8439).
    c = Cipher(algorithms.ChaCha20(K, ctr.to_bytes(4,"little")+nonce), mode=None).encryptor()
    return c.update(bytes(64*4))
def poly_rs(K, nonce):
    kb = cc_blocks(K,nonce,0)[:32]
    r = int.from_bytes(kb[:16],"little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(kb[16:],"little"); return r, s
def lin(r, exps_coeff, m):     # Contribution of known blocks: sum (c + 2^128) * r^(m-i+1).
    return sum(((c + (1<<128)) * pow(r, m-i+1, p)) for i,c in exps_coeff) % p

def cha_salamander(K1, K2, P1blk, P2blk, nonce):
    ks = lambda K, blk: cc_blocks(K,nonce,1)[16*blk:16*blk+16]
    c1 = int.from_bytes(bytes(a^b for a,b in zip(P1blk, ks(K1,0))),"little")
    c2 = int.from_bytes(bytes(a^b for a,b in zip(P2blk, ks(K2,1))),"little")
    (r1,s1),(r2,s2) = poly_rs(K1,nonce), poly_rs(K2,nonce)
    m = 5                                  # Four ciphertext blocks plus the length block.
    Lblk = (0).to_bytes(8,"little")+(64).to_bytes(8,"little")
    Lc = int.from_bytes(Lblk,"little")
    base = lambda r: (lin(r, [(1,c1),(2,c2),(5,Lc)], m) + (1<<128)*(pow(r,3,p)+pow(r,2,p))) % p
    # Unknown c3 and c4 satisfy acc_k = base_k + c3*r^3 + c4*r^2 (mod p).
    while True:
        T = secrets.randbits(128)
        for j1 in range(4):
            for j2 in range(4):
                t1 = (((T - s1) % (1<<128)) + j1*(1<<128)) % p
                t2 = (((T - s2) % (1<<128)) + j2*(1<<128)) % p
                b1, b2 = (t1-base(r1))%p, (t2-base(r2))%p
                a11,a12,a21,a22 = pow(r1,3,p),pow(r1,2,p),pow(r2,3,p),pow(r2,2,p)
                det = (a11*a22 - a12*a21) % p
                if det == 0: continue
                di = pow(det, -1, p)
                c3 = ((b1*a22 - a12*b2)*di) % p
                c4 = ((a11*b2 - b1*a21)*di) % p
                if c3 < (1<<128) and c4 < (1<<128):
                    ct = b"".join(x.to_bytes(16,"little") for x in (c1,c2,c3,c4))
                    return ct + T.to_bytes(16,"little")

