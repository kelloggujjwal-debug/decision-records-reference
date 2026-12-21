"""Reference implementation of a verifiable decision record.

Implements the constructs of "Decisions That Remember: Design Principles for
Verifiable Decision Records in Agentic AI":

  DP1  compiled policy structure A, identified by h_A; field set F_A derived
       from A before any value is fetched; traced walk recording path pi.
  DP2  fixed-size record R = (h_A, c_x, v, h_pi, t, a, key_id, sigma),
       Ed25519 signature; signing key referenced by a key identifier so that
       rotated keys still verify old records.
  DP3  facts carry value, timestamp, validity period, source and version;
       a model output is committed as a value with its model version.
  DP4  hiding positional commitment: each canonical fact is hashed with its
       own 16-byte random salt into a Merkle tree; opening = value + salt +
       authentication path; erasure destroys value and salt together.

Everything here is synthetic and local: no network, no real customer data.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

VERDICTS = ("allow", "deny", "escalate")
UNKNOWN = "__unknown__"
STALE = "__stale__"
FORMAT_VERSION = 1


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def canon(obj) -> bytes:
    """One canonical serialization for every writer (sorted keys, no spaces)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


# --------------------------------------------------------------------- DP1
@dataclass
class Policy:
    """Compiled decision structure: a complete binary tree of depth d.

    Internal node k tests field `fields[k]` against `thresholds[k]`.
    Edge ids: node k -> child 2k+1 is transition 2k+1 ("le"), -> 2k+2 is
    transition 2k+2 ("gt"). Leaves carry verdicts. A field typed unknown or
    stale always takes the fail-closed branch to a dedicated escalate leaf.
    """

    depth: int
    n_fields: int
    fields: list[int]
    thresholds: list[float]
    leaves: list[str]
    schema: list[str]

    @property
    def n_internal(self) -> int:
        return 2 ** self.depth - 1

    @property
    def n_transitions(self) -> int:
        return 2 ** (self.depth + 1) - 2

    def serialize(self) -> bytes:
        return canon(
            {
                "depth": self.depth,
                "schema": self.schema,
                "fields": self.fields,
                "thresholds": self.thresholds,
                "leaves": self.leaves,
            }
        )

    def h(self) -> bytes:
        """Policy identity, computed once at compile time (registry key)."""
        if not hasattr(self, "_h"):
            self._h = sha256(self.serialize())
        return self._h

    def rehash(self) -> bytes:
        """Recompute h_A from the policy content, as an outside verifier must."""
        return sha256(self.serialize())

    def field_set(self) -> list[str]:
        """F_A, derived from A before any value is fetched."""
        return list(self.schema)


def compile_policy(depth: int, n_fields: int, seed: int) -> Policy:
    import random

    rng = random.Random(seed)
    n_int = 2 ** depth - 1
    schema = [f"f{i:04d}" for i in range(n_fields)]
    fields = [rng.randrange(n_fields) for _ in range(n_int)]
    thresholds = [round(rng.random(), 6) for _ in range(n_int)]
    leaves = [rng.choice(VERDICTS) for _ in range(2 ** depth)]
    return Policy(depth, n_fields, fields, thresholds, leaves, schema)


def walk(policy: Policy, value_of) -> tuple[str, list[int], list[int]]:
    """Traced evaluation. value_of(i) returns a float, UNKNOWN or STALE.

    Returns (verdict, path of transition ids, field indices consulted)."""
    k, path, used = 0, [], []
    for _ in range(policy.depth):
        fi = policy.fields[k]
        used.append(fi)
        val = value_of(fi)
        if val in (UNKNOWN, STALE):
            path.append(-1 - k)  # fail-closed edge out of node k
            return "escalate", path, used
        child = 2 * k + 1 if val <= policy.thresholds[k] else 2 * k + 2
        path.append(child)
        k = child
    return policy.leaves[k - policy.n_internal], path, used


def path_bytes(path: list[int]) -> bytes:
    return struct.pack(f">{len(path)}i", *path)


# --------------------------------------------------------------------- DP4
class SaltedMerkle:
    """Hiding positional commitment over canonical facts."""

    def __init__(self, items: list[bytes], salts: list[bytes] | None = None):
        n = len(items)
        self.salts = salts if salts is not None else [os.urandom(16) for _ in range(n)]
        self.items = list(items)
        size = 1
        while size < n:
            size *= 2
        self.size = size
        leaves = [sha256(b"\x00" + self.salts[i] + items[i]) for i in range(n)]
        leaves += [sha256(b"\x02pad%d" % i) for i in range(n, size)]
        self.levels = [leaves]
        while len(self.levels[-1]) > 1:
            prev = self.levels[-1]
            self.levels.append(
                [sha256(b"\x01" + prev[j] + prev[j + 1]) for j in range(0, len(prev), 2)]
            )

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def open(self, i: int):
        if self.items[i] is None:
            raise KeyError("erased")
        proof, idx = [], i
        for lvl in self.levels[:-1]:
            proof.append(lvl[idx ^ 1])
            idx //= 2
        return self.items[i], self.salts[i], proof

    def erase(self, i: int) -> None:
        """Destroy value and salt; the leaf hash stays so other proofs hold."""
        self.items[i] = None
        self.salts[i] = None

    def stored_bytes(self) -> int:
        vals = sum(len(x) for x in self.items if x is not None)
        salts = sum(len(s) for s in self.salts if s is not None)
        nodes = sum(len(l) for l in self.levels) * 32
        return vals + salts + nodes


def verify_opening(root: bytes, i: int, item: bytes, salt: bytes, proof) -> bool:
    h, idx = sha256(b"\x00" + salt + item), i
    for sib in proof:
        h = sha256(b"\x01" + h + sib) if idx % 2 == 0 else sha256(b"\x01" + sib + h)
        idx //= 2
    return h == root


# --------------------------------------------------------------------- DP2
RECORD_FMT = ">B32s32sB32sQ16sH64s"  # version, h_A, c_x, v, h_pi, t, a, key_id, sigma
RECORD_SIZE = struct.calcsize(RECORD_FMT)


@dataclass
class Record:
    h_A: bytes
    c_x: bytes
    v: int
    h_pi: bytes
    t: int
    a: bytes
    key_id: int
    sigma: bytes = b""

    def body(self) -> bytes:
        return struct.pack(
            ">B32s32sB32sQ16sH", FORMAT_VERSION, self.h_A, self.c_x, self.v,
            self.h_pi, self.t, self.a, self.key_id,
        )

    def pack(self) -> bytes:
        return struct.pack(
            RECORD_FMT, FORMAT_VERSION, self.h_A, self.c_x, self.v, self.h_pi,
            self.t, self.a, self.key_id, self.sigma,
        )

    @staticmethod
    def unpack(b: bytes) -> "Record":
        ver, h_A, c_x, v, h_pi, t, a, kid, sig = struct.unpack(RECORD_FMT, b)
        assert ver == FORMAT_VERSION
        return Record(h_A, c_x, v, h_pi, t, a, kid, sig)


@dataclass
class KeyRegistry:
    """Signing keys with validity periods, so rotated keys verify old records."""

    keys: dict = field(default_factory=dict)  # key_id -> (pubkey, valid_from, valid_to)

    def add(self, kid: int, pub: Ed25519PublicKey, frm: int, to: int) -> None:
        self.keys[kid] = (pub, frm, to)

    def verify(self, rec: Record) -> bool:
        if rec.key_id not in self.keys:
            return False
        pub, frm, to = self.keys[rec.key_id]
        if not (frm <= rec.t <= to):
            return False
        try:
            pub.verify(rec.sigma, rec.body())
            return True
        except Exception:
            return False


def fact(i: int, value, t: int, source: str = "resolver", version: str = "1") -> bytes:
    return canon({"i": i, "value": value, "ts": t, "valid_until": t + 86_400,
                  "source": source, "version": version})


@dataclass
class Decision:
    record: Record
    packed: bytes
    path: list[int]
    used: list[int]
    tree: SaltedMerkle
    facts: list[bytes]
    values: list


def decide(policy: Policy, resolve, signer: Ed25519PrivateKey, key_id: int,
           t: int, action_id: bytes) -> Decision:
    """Full decision: derive F_A, resolve, canonicalize, commit, walk, sign."""
    F = policy.field_set()                      # DP1: derived before fetching
    values = [resolve(i) for i in range(len(F))]
    facts = [fact(i, values[i], t) for i in range(len(F))]
    tree = SaltedMerkle(facts)                  # DP4: commit before acting
    verdict, path, used = walk(policy, lambda i: values[i])
    rec = Record(policy.h(), tree.root, VERDICTS.index(verdict),
                 sha256(path_bytes(path)), t, action_id, key_id)
    rec.sigma = signer.sign(rec.body())
    return Decision(rec, rec.pack(), path, used, tree, facts, values)


def verify(packed: bytes, policy: Policy, path: list[int], openings: dict,
           registry: KeyRegistry, check_policy_hash: bool = True) -> bool:
    """Verify a record against the policy it names, the disclosed path and
    the openings for the fields on that path. Does not re-run resolvers."""
    rec = Record.unpack(packed)
    if not registry.verify(rec):
        return False
    if check_policy_hash and policy.rehash() != rec.h_A:
        return False
    if sha256(path_bytes(path)) != rec.h_pi:
        return False
    k = 0
    for step in path:
        fi = policy.fields[k]
        item, salt, proof = openings[fi]
        if not verify_opening(rec.c_x, fi, item, salt, proof):
            return False
        val = json.loads(item)["value"]
        if step < 0:
            if step != -1 - k or val not in (UNKNOWN, STALE):
                return False
            return rec.v == VERDICTS.index("escalate")
        want = 2 * k + 1 if val <= policy.thresholds[k] else 2 * k + 2
        if step != want:
            return False
        k = step
    return policy.leaves[k - policy.n_internal] == VERDICTS[rec.v]


def rederive(packed: bytes, policy: Policy, openings: dict) -> str:
    """Re-derive the verdict from the record's policy and the opened facts."""
    def value_of(i):
        return json.loads(openings[i][0])["value"]
    verdict, path, _ = walk(policy, value_of)
    return verdict
