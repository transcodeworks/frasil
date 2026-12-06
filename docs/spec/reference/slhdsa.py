"""SLH-DSA-SHA2-192s, written out for the reference script.

SLH-DSA follows FIPS 205 (Stateless Hash-Based Digital Signature Standard,
August 2024); its algorithm numbers are cited below. Only the parameter set
SLH-DSA-SHA2-192s (section 11, table 2) is written out, with the SHA2
functions of section 11.2.2 (security categories 3 and 5), because it is the
one crypto.md uses: a device's continuity key is
`slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (Algorithm 18) from three
components it derives (crypto.md, section 2.7), and the device checks the
derivation with one deterministic `slh_sign_internal` (Algorithm 19, with
no `addrnd`) over the empty message and `slh_verify_internal` (Algorithm
20).

Nothing here comes from any implementation. `self_test` checks the code
against the known answers vendored in `kats/slhdsa-sha2-192s.json`: a subset
of NIST's ACVP-Server vectors for SLH-DSA-SHA2-192s; the file's "source" key
says which. It also checks the fixed answer below, over the empty message.
crypto.py writes both into crypto.json's `continuity_keys`, which
`frasil-crypto`'s tests check.

Only the standard library (SHA-256, SHA-512, HMAC) is used. It is slow (a
signature takes some seconds), and it is not constant time: it is for test
vectors only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
from pathlib import Path

# ---------------------------------------------------------------------------
# Parameters: FIPS 205, section 11, table 2, SLH-DSA-SHA2-192s.

N = 24  # n, the security parameter in bytes
H = 63  # h, the hypertree's height
D = 7  # d, its layers
HP = 9  # h' = h / d, the height of each XMSS tree
A = 14  # a, the height of each FORS tree
K = 17  # k, the FORS trees
LG_W = 4  # lg_w
M = 39  # m, the bytes of H_msg's output

W = 1 << LG_W  # 16
LEN1 = (8 * N + LG_W - 1) // LG_W  # 48 (equation 5.1)
LEN2 = 3  # floor(log2(LEN1 * (W - 1)) / LG_W) + 1 (equation 5.3)
LEN = LEN1 + LEN2  # 51

PUBLIC_KEY_BYTES = 2 * N  # 48: PK.seed || PK.root
SECRET_KEY_BYTES = 4 * N  # 96: SK.seed || SK.prf || PK.seed || PK.root
SIGNATURE_BYTES = N * (1 + K * (1 + A) + H + D * LEN)  # 16,224

# Address types (section 4.2, table 1).
WOTS_HASH = 0
WOTS_PK = 1
TREE = 2
FORS_TREE = 3
FORS_ROOTS = 4
WOTS_PRF = 5
FORS_PRF = 6


# ---------------------------------------------------------------------------
# Addresses. An address is 32 bytes (section 4.2): layer (4), tree (12),
# type (4), then three words whose meaning depends on the type (key pair,
# chain or tree height, hash or tree index). The SHA2 functions hash the
# 22-byte compressed form ADRSc = ADRS[3] || ADRS[8:16] || ADRS[19] ||
# ADRS[20:32] (section 11.2). Every tree address here is below 2^54, so the
# four bytes the compression drops are zero.


def _adrs_c(layer: int, tree: int, type_: int, w1: int = 0, w2: int = 0, w3: int = 0) -> bytes:
    return struct.pack(">BQBIII", layer, tree, type_, w1, w2, w3)


# ---------------------------------------------------------------------------
# The hash functions of section 11.2.2, for n = 24. PK.seed is padded with
# zeros to SHA-256's or SHA-512's block, so the padded prefix is hashed once
# per key and copied.


class _Hashes:
    def __init__(self, pk_seed: bytes):
        self.pk_seed = pk_seed
        self._256 = hashlib.sha256(pk_seed + bytes(64 - N))
        self._512 = hashlib.sha512(pk_seed + bytes(128 - N))

    # PRF(PK.seed, SK.seed, ADRS) = Trunc_n(SHA-256(PK.seed || toByte(0, 64 − n) || ADRSc || SK.seed))
    def prf(self, sk_seed: bytes, adrs_c: bytes) -> bytes:
        h = self._256.copy()
        h.update(adrs_c + sk_seed)
        return h.digest()[:N]

    # F(PK.seed, ADRS, M1) = Trunc_n(SHA-256(PK.seed || toByte(0, 64 − n) || ADRSc || M1))
    def f(self, adrs_c: bytes, m1: bytes) -> bytes:
        h = self._256.copy()
        h.update(adrs_c + m1)
        return h.digest()[:N]

    # H(PK.seed, ADRS, M2) and T_l(PK.seed, ADRS, M_l) =
    # Trunc_n(SHA-512(PK.seed || toByte(0, 128 − n) || ADRSc || M))
    def h(self, adrs_c: bytes, m: bytes) -> bytes:
        h = self._512.copy()
        h.update(adrs_c + m)
        return h.digest()[:N]

    t = h


# PRF_msg(SK.prf, opt_rand, M) = Trunc_n(HMAC-SHA-512(SK.prf, opt_rand || M))
def _prf_msg(sk_prf: bytes, opt_rand: bytes, message: bytes) -> bytes:
    return hmac.new(sk_prf, opt_rand + message, hashlib.sha512).digest()[:N]


def _mgf1_sha512(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha512(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


# H_msg(R, PK.seed, PK.root, M) =
# MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root || M), m)
def _h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, message: bytes) -> bytes:
    inner = hashlib.sha512(r + pk_seed + pk_root + message).digest()
    return _mgf1_sha512(r + pk_seed + inner, M)


# ---------------------------------------------------------------------------
# Algorithm 4: base_2b, the b-bit digits of X, most significant first.


def _base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    i = bits = total = 0
    out = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


# ---------------------------------------------------------------------------
# WOTS+ (section 5). A WOTS+ key is named by its layer, tree and key pair.


# Algorithm 5: chain(X, i, s, PK.seed, ADRS), chain address `c`.
def _chain(hs: _Hashes, x: bytes, i: int, s: int, layer: int, tree: int, kp: int, c: int) -> bytes:
    prefix = struct.pack(">BQBII", layer, tree, WOTS_HASH, kp, c)
    for j in range(i, i + s):
        x = hs.f(prefix + j.to_bytes(4, "big"), x)
    return x


def _wots_sk(hs: _Hashes, sk_seed: bytes, layer: int, tree: int, kp: int, c: int) -> bytes:
    return hs.prf(sk_seed, _adrs_c(layer, tree, WOTS_PRF, kp, c, 0))


# The base-w digits of a message with its checksum (Algorithms 7 and 8).
def _wots_digits(message: bytes) -> list[int]:
    digits = _base_2b(message, LG_W, LEN1)
    csum = sum(W - 1 - v for v in digits)
    csum <<= (8 - (LEN2 * LG_W) % 8) % 8
    return digits + _base_2b(csum.to_bytes((LEN2 * LG_W + 7) // 8, "big"), LG_W, LEN2)


# Algorithm 6: wots_pkGen.
def _wots_pk_gen(hs: _Hashes, sk_seed: bytes, layer: int, tree: int, kp: int) -> bytes:
    tops = b"".join(
        _chain(hs, _wots_sk(hs, sk_seed, layer, tree, kp, c), 0, W - 1, layer, tree, kp, c)
        for c in range(LEN)
    )
    return hs.t(_adrs_c(layer, tree, WOTS_PK, kp), tops)


# Algorithm 7: wots_sign.
def _wots_sign(hs: _Hashes, message: bytes, sk_seed: bytes, layer: int, tree: int, kp: int) -> bytes:
    return b"".join(
        _chain(hs, _wots_sk(hs, sk_seed, layer, tree, kp, c), 0, v, layer, tree, kp, c)
        for c, v in enumerate(_wots_digits(message))
    )


# Algorithm 8: wots_pkFromSig.
def _wots_pk_from_sig(hs: _Hashes, sig: bytes, message: bytes, layer: int, tree: int, kp: int) -> bytes:
    tops = b"".join(
        _chain(hs, sig[c * N : (c + 1) * N], v, W - 1 - v, layer, tree, kp, c)
        for c, v in enumerate(_wots_digits(message))
    )
    return hs.t(_adrs_c(layer, tree, WOTS_PK, kp), tops)


# ---------------------------------------------------------------------------
# XMSS (section 6).


# Every level of one XMSS tree, leaves first: what Algorithm 9 (xmss_node)
# computes for each node, bottom up, so that a signature's authentication
# path is read off the levels rather than recomputed node by node.
def _xmss_levels(hs: _Hashes, sk_seed: bytes, layer: int, tree: int) -> list[list[bytes]]:
    level = [_wots_pk_gen(hs, sk_seed, layer, tree, i) for i in range(1 << HP)]
    levels = [level]
    for z in range(1, HP + 1):
        level = [
            hs.h(_adrs_c(layer, tree, TREE, 0, z, i), level[2 * i] + level[2 * i + 1])
            for i in range(len(level) // 2)
        ]
        levels.append(level)
    return levels


# Algorithm 10: xmss_sign. Returns the signature and the tree's root.
def _xmss_sign(hs: _Hashes, message: bytes, sk_seed: bytes, idx: int, layer: int, tree: int) -> tuple[bytes, bytes]:
    levels = _xmss_levels(hs, sk_seed, layer, tree)
    auth = b"".join(levels[j][(idx >> j) ^ 1] for j in range(HP))
    return _wots_sign(hs, message, sk_seed, layer, tree, idx) + auth, levels[HP][0]


# Algorithm 11: xmss_pkFromSig.
def _xmss_pk_from_sig(hs: _Hashes, idx: int, sig: bytes, message: bytes, layer: int, tree: int) -> bytes:
    node = _wots_pk_from_sig(hs, sig[: LEN * N], message, layer, tree, idx)
    auth = sig[LEN * N :]
    index = idx
    for k in range(HP):
        sibling = auth[k * N : (k + 1) * N]
        if (idx >> k) & 1 == 0:
            index //= 2
            node = hs.h(_adrs_c(layer, tree, TREE, 0, k + 1, index), node + sibling)
        else:
            index = (index - 1) // 2
            node = hs.h(_adrs_c(layer, tree, TREE, 0, k + 1, index), sibling + node)
    return node


# ---------------------------------------------------------------------------
# The hypertree (section 7).

XMSS_SIG_BYTES = (LEN + HP) * N


# Algorithm 12: ht_sign. Each layer's root is the root xmss_sign computed,
# which is what Algorithm 11 recomputes from that layer's signature.
def _ht_sign(hs: _Hashes, message: bytes, sk_seed: bytes, idx_tree: int, idx_leaf: int) -> bytes:
    sig, root = _xmss_sign(hs, message, sk_seed, idx_leaf, 0, idx_tree)
    out = [sig]
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        sig, root = _xmss_sign(hs, root, sk_seed, idx_leaf, j, idx_tree)
        out.append(sig)
    return b"".join(out)


# Algorithm 13: ht_verify.
def _ht_verify(hs: _Hashes, message: bytes, sig: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:
    node = _xmss_pk_from_sig(hs, idx_leaf, sig[:XMSS_SIG_BYTES], message, 0, idx_tree)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        part = sig[j * XMSS_SIG_BYTES : (j + 1) * XMSS_SIG_BYTES]
        node = _xmss_pk_from_sig(hs, idx_leaf, part, node, j, idx_tree)
    return node == pk_root


# ---------------------------------------------------------------------------
# FORS (section 8). The FORS key is named by the tree address and key pair
# of the hypertree leaf that signs it, at layer 0.


# Algorithm 14: fors_skGen.
def _fors_sk(hs: _Hashes, sk_seed: bytes, tree: int, kp: int, idx: int) -> bytes:
    return hs.prf(sk_seed, _adrs_c(0, tree, FORS_PRF, kp, 0, idx))


# Algorithm 17: fors_pkFromSig, from the leaves of each of the k trees.
def _fors_pk_from_sig(hs: _Hashes, sig: bytes, md: bytes, tree: int, kp: int) -> bytes:
    indices = _base_2b(md, A, K)
    roots = []
    for i in range(K):
        part = sig[i * (A + 1) * N : (i + 1) * (A + 1) * N]
        index = (i << A) + indices[i]
        node = hs.f(_adrs_c(0, tree, FORS_TREE, kp, 0, index), part[:N])
        for j in range(A):
            sibling = part[(j + 1) * N : (j + 2) * N]
            if (indices[i] >> j) & 1 == 0:
                index //= 2
                node = hs.h(_adrs_c(0, tree, FORS_TREE, kp, j + 1, index), node + sibling)
            else:
                index = (index - 1) // 2
                node = hs.h(_adrs_c(0, tree, FORS_TREE, kp, j + 1, index), sibling + node)
        roots.append(node)
    return hs.t(_adrs_c(0, tree, FORS_ROOTS, kp), b"".join(roots))


# Algorithm 16: fors_sign. Each of the k trees is computed whole, bottom up,
# as Algorithm 15 (fors_node) defines its nodes; the authentication path is
# read off its levels.
def _fors_sign(hs: _Hashes, md: bytes, sk_seed: bytes, tree: int, kp: int) -> bytes:
    indices = _base_2b(md, A, K)
    out = []
    for i in range(K):
        base = i << A
        level = [
            hs.f(_adrs_c(0, tree, FORS_TREE, kp, 0, base + t), _fors_sk(hs, sk_seed, tree, kp, base + t))
            for t in range(1 << A)
        ]
        out.append(_fors_sk(hs, sk_seed, tree, kp, base + indices[i]))
        for j in range(A):
            out.append(level[(indices[i] >> j) ^ 1])
            offset = i << (A - j - 1)
            level = [
                hs.h(_adrs_c(0, tree, FORS_TREE, kp, j + 1, offset + t), level[2 * t] + level[2 * t + 1])
                for t in range(len(level) // 2)
            ]
    return b"".join(out)


# ---------------------------------------------------------------------------
# SLH-DSA (section 9).


# Algorithm 18: slh_keygen_internal. Returns (SK, PK).
def slh_keygen_internal(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
    assert len(sk_seed) == len(sk_prf) == len(pk_seed) == N
    hs = _Hashes(pk_seed)
    pk_root = _xmss_levels(hs, sk_seed, D - 1, 0)[HP][0]
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


# Lines 6 to 9 of Algorithms 19 and 20: md, idx_tree and idx_leaf.
def _split_digest(digest: bytes) -> tuple[bytes, int, int]:
    md_bytes = (K * A + 7) // 8  # 30
    tree_bytes = (H - H // D + 7) // 8  # 7
    leaf_bytes = (H // D + 7) // 8  # 2
    md = digest[:md_bytes]
    idx_tree = int.from_bytes(digest[md_bytes : md_bytes + tree_bytes], "big") % (1 << (H - H // D))
    rest = digest[md_bytes + tree_bytes : md_bytes + tree_bytes + leaf_bytes]
    idx_leaf = int.from_bytes(rest, "big") % (1 << (H // D))
    return md, idx_tree, idx_leaf


# Algorithm 19: slh_sign_internal. Without `addrnd` it is the deterministic
# variant: opt_rand is PK.seed.
def slh_sign_internal(message: bytes, sk: bytes, addrnd: bytes | None = None) -> bytes:
    assert len(sk) == SECRET_KEY_BYTES
    sk_seed, sk_prf, pk_seed, pk_root = (sk[i * N : (i + 1) * N] for i in range(4))
    hs = _Hashes(pk_seed)
    opt_rand = pk_seed if addrnd is None else addrnd
    r = _prf_msg(sk_prf, opt_rand, message)
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, message))
    sig_fors = _fors_sign(hs, md, sk_seed, idx_tree, idx_leaf)
    pk_fors = _fors_pk_from_sig(hs, sig_fors, md, idx_tree, idx_leaf)
    sig_ht = _ht_sign(hs, pk_fors, sk_seed, idx_tree, idx_leaf)
    sig = r + sig_fors + sig_ht
    assert len(sig) == SIGNATURE_BYTES
    return sig


# Algorithm 20: slh_verify_internal.
def slh_verify_internal(message: bytes, sig: bytes, pk: bytes) -> bool:
    if len(pk) != PUBLIC_KEY_BYTES or len(sig) != SIGNATURE_BYTES:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    hs = _Hashes(pk_seed)
    r = sig[:N]
    fors_bytes = K * (A + 1) * N
    sig_fors, sig_ht = sig[N : N + fors_bytes], sig[N + fors_bytes :]
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, message))
    pk_fors = _fors_pk_from_sig(hs, sig_fors, md, idx_tree, idx_leaf)
    return _ht_verify(hs, pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)


# M' of the pure external interface, Algorithms 22 and 24:
# toByte(0, 1) || toByte(|ctx|, 1) || ctx || M.
def message_prime(message: bytes, context: bytes = b"") -> bytes:
    if len(context) > 255:
        raise ValueError("a context is at most 255 bytes")
    return bytes([0, len(context)]) + context + message


# ---------------------------------------------------------------------------
# Self-test against the vendored known answers.

KATS = Path(__file__).resolve().parent / "kats" / "slhdsa-sha2-192s.json"

# A fixed answer over the empty message, on components NIST did not choose:
# SK.seed = 0x00..0x17, SK.prf = 0x18..0x2f, PK.seed = 0x30..0x47. The
# public key, and the SHA-256 of the deterministic signature
# slh_sign_internal gives over the empty message, as a device's check of its
# derivation signs it (crypto.md, section 2.7, "Checking the derivation").
# frasil-crypto's tests (tests/it/continuity_keys.rs) check the same two values.
EMPTY_MESSAGE_COMPONENTS = bytes(range(3 * N))
EMPTY_MESSAGE_PUBLIC_KEY = (
    "303132333435363738393a3b3c3d3e3f4041424344454647"
    "b6f282ce116ff59bce2d9fc4a67c6031dabdce326c34f541"
)
EMPTY_MESSAGE_SIGNATURE_SHA256 = "109483b5a9d1e0615dbc053f90bfaa4b47444273b1aa23e9832d1d81a5b51d4b"


def self_test() -> None:
    kats = json.loads(KATS.read_text())
    x = bytes.fromhex

    # The sizes of table 2.
    assert (N, LEN, PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES) == (24, 51, 48, 96, 16224)

    # Key generation (ACVP keyGen): the three components in, SK and PK out.
    for case in kats["keyGen"]:
        sk, pk = slh_keygen_internal(x(case["skSeed"]), x(case["skPrf"]), x(case["pkSeed"]))
        assert sk.hex() == case["sk"], f"SLH-DSA keyGen sk, tcId {case['tcId']}"
        assert pk.hex() == case["pk"], f"SLH-DSA keyGen pk, tcId {case['tcId']}"
    assert len(kats["keyGen"]) == 10

    # Deterministic signing (ACVP sigGen): the internal interface signs the
    # message as it is; the external one signs M'.
    for case in kats["sigGen"]:
        sk = x(case["sk"])
        assert sk[2 * N :] == x(case["pk"])
        if case["signatureInterface"] == "internal":
            m = x(case["message"])
        else:
            m = message_prime(x(case["message"]), x(case["context"]))
        sig = slh_sign_internal(m, sk)
        assert sig.hex() == case["signature"], f"SLH-DSA sigGen, tcId {case['tcId']}"
        assert slh_verify_internal(m, sig, x(case["pk"]))

    # Verification (ACVP sigVer, internal interface), valid and invalid.
    for case in kats["sigVer"]:
        ok = slh_verify_internal(x(case["message"]), x(case["signature"]), x(case["pk"]))
        assert ok == case["testPassed"], f"SLH-DSA sigVer, tcId {case['tcId']}"
    assert sorted(c["testPassed"] for c in kats["sigVer"]) == [False] * 6 + [True]

    # The empty message.
    c = EMPTY_MESSAGE_COMPONENTS
    sk, pk = slh_keygen_internal(c[:N], c[N : 2 * N], c[2 * N :])
    assert pk.hex() == EMPTY_MESSAGE_PUBLIC_KEY, "SLH-DSA, the fixed public key"
    sig = slh_sign_internal(b"", sk)
    assert hashlib.sha256(sig).hexdigest() == EMPTY_MESSAGE_SIGNATURE_SHA256, "SLH-DSA, the fixed signature"
    assert slh_verify_internal(b"", sig, pk)
    assert not slh_verify_internal(b"\x00", sig, pk)


if __name__ == "__main__":
    self_test()
    print("ok")
