"""Unhosted spaces (ext-unhosted-spaces.md), protocol 1, written from the
specification, independently of any implementation: descriptor key 5 as an
implementation of the document reads it, the same space as one that lacks
the document judges it, and the grant graph's rule for it. The descriptor's
reading and the grant graph are spaces.py's."""

from __future__ import annotations

import keygraph as kg
import spaces as S
from formats import cbor_bytes, cbor_text, example
from primitives import SpecError

NEW_LABELS: list[bytes] = []


def descriptor_vectors() -> dict:
    """Section 2.1: read, refused and held descriptors, at an implementation
    of this document."""
    accepted = []
    for name, data in [
            ("an unhosted space", S.encode_descriptor(S.KIND_SPACE, unhosted=True)),
            ("an unhosted space an application calls \"notes\"",
             S.encode_descriptor(S.KIND_SPACE, application="notes", unhosted=True))]:
        read = S.read_descriptor(data, unhosted_spaces=True)
        assert read["unhosted"] and not read.get("reserved"), name
        accepted.append({"name": name, "descriptor": S.h(data),
                         "kind": S.KIND_NAMES[read["kind"]],
                         "application": read["application"], "unhosted": True})
    refusals = []
    for name, data in [
            ("key 5 of 0", kg.c_map([(1, kg.c_uint(1)), (5, kg.c_uint(0))])),
            ("key 5 of 2", kg.c_map([(1, kg.c_uint(1)), (5, kg.c_uint(2))])),
            ("key 5 as text", kg.c_map([(1, kg.c_uint(1)), (5, cbor_text("1"))])),
            ("key 5 as bytes", kg.c_map([(1, kg.c_uint(1)), (5, cbor_bytes(b"\x01"))]))]:
        try:
            S.read_descriptor(data, unhosted_spaces=True)
        except SpecError as error:
            refusals.append({"name": name, "descriptor": S.h(data), "error": error.error})
            continue
        raise AssertionError(name)
    parent = example("spaces/space/P")
    held = []
    for name, data in [
            ("an unhosted restricted space",
             kg.c_map([(1, kg.c_uint(1)), (2, kg.c_uint(1)), (3, cbor_bytes(parent)),
                       (5, kg.c_uint(1))])),
            ("an unhosted carve-out",
             kg.c_map([(1, kg.c_uint(1)), (2, kg.c_uint(2)), (3, cbor_bytes(parent)),
                       (5, kg.c_uint(1))])),
            ("an unhosted space with key 6",
             kg.c_map([(1, kg.c_uint(1)), (5, kg.c_uint(1)), (6, kg.c_uint(0))]))]:
        read = S.read_descriptor(data, unhosted_spaces=True)
        assert read["reserved"] and not read["unhosted"], name
        held.append({"name": name, "descriptor": S.h(data), "kind": read["kind"],
                     "outcome": "ExtensionRequired"})
    return {"accepted": accepted, "refusals": refusals, "held": held}


def lacking_vectors() -> dict:
    """The table "A core implementation that lacks this extension": the
    descriptor reads as a later document's, the genesis is valid, and every
    later event is held."""
    data = S.encode_descriptor(S.KIND_SPACE, unhosted=True)
    read = S.read_descriptor(data)
    assert read["reserved"]
    return {"descriptor": {"name": "an unhosted space", "descriptor": S.h(data),
                           "kind": read["kind"], "outcome": "ExtensionRequired",
                           "mark": S.marks_unhosted(data)},
            "genesis": S.held_genesis("descriptor key 5", data)}


def grant_vectors() -> dict:
    """roster.md, 3.3: an edge to an unhosted space never counts, at every
    implementation (GrantOfReserved)."""
    X = S.Space("X", grants=[S.Grant(S._eid("X/U"), "space", "U", S.WRITE)])
    U = S.Space("U", unhosted=True)
    edges = S.effective_edges({"X": X, "U": U})
    assert edges[S._eid("X/U")] == "GrantOfReserved"
    return {"name": "a grant of an unhosted space never counts, at every implementation",
            "edge": S.h(S._eid("X/U")), "verdict": edges[S._eid("X/U")]}


def welcome_key_vectors() -> dict:
    """admission.md, "The welcome", key 10: set exactly for an unhosted
    space; a client that reads keys 1 to 9 only refuses it; refused values;
    and a welcome that disagrees with the genesis, once read."""
    import admission as A
    wrap = (example("unhosted/welcome/wrap") * 39)[:kg.WRAP_BYTES]

    def plain(unhosted: bool) -> bytes:
        return A.welcome_plain(example("unhosted/welcome/space"),
                               example("unhosted/welcome/event"), b"\x01" * 32, b"", wrap,
                               example("unhosted/welcome/approver"), [], unhosted=unhosted)

    marked, unmarked = plain(True), plain(False)
    assert A.read_welcome(marked)["unhosted"] and not A.read_welcome(unmarked)["unhosted"]

    def outcome(function, *args) -> str:
        try:
            function(*args)
        except SpecError as error:
            return error.error
        return "read"

    def with_key_10(value: bytes) -> bytes:
        # Key 10 appended to the unmarked welcome's map: one more entry.
        assert unmarked[0] == 0xa8
        return bytes([0xa9]) + unmarked[1:] + kg.c_uint(10) + value

    assert with_key_10(kg.c_uint(1)) == marked
    refusals = [{"name": name, "welcome": S.h(data), "error": outcome(A.read_welcome, data)}
                for name, data in [("key 10 of 0", with_key_10(kg.c_uint(0))),
                                   ("key 10 of 2", with_key_10(kg.c_uint(2))),
                                   ("key 10 as text", with_key_10(cbor_text("1")))]]
    assert all(r["error"] == "Malformed" for r in refusals)
    return {
        "key": A.WELCOME_UNHOSTED_KEY,
        "welcomes": [
            {"name": "a welcome to an unhosted space", "welcome": S.h(marked),
             "unhosted": True, "keys_1_to_9": outcome(A.read_welcome, marked, 9)},
            {"name": "a welcome to a hosted space", "welcome": S.h(unmarked),
             "unhosted": False, "keys_1_to_9": outcome(A.read_welcome, unmarked, 9)},
        ],
        "refusals": refusals,
        "marks": [{"welcome_unhosted": w, "genesis_unhosted": g,
                   "outcome": A.welcome_mark(w, g)}
                  for w in (False, True) for g in (False, True)],
    }


def ext_unhosted_spaces_vectors() -> dict:
    return {
        "parameters": {"descriptor_key": S.UNHOSTED_KEY, "value": 1},
        "descriptors": descriptor_vectors(),
        "lacking": lacking_vectors(),
        "grant": grant_vectors(),
        "welcome_key": welcome_key_vectors(),
    }


def self_test() -> None:
    plain = S.encode_descriptor(S.KIND_SPACE)
    assert not S.read_descriptor(plain, unhosted_spaces=True)["unhosted"]
    marked = S.encode_descriptor(S.KIND_SPACE, unhosted=True)
    assert marked == bytes.fromhex("a201010501")
    assert S.read_descriptor(marked, unhosted_spaces=True)["unhosted"]
    assert S.marks_unhosted(marked) and not S.marks_unhosted(plain)
