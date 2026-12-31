"""The two forms of a checkpoint record (roster.md, 2.8 The checkpoint
record, "The second form"), written from the specification: the `slot`
entries each form gives an administrator, in a space with an administrator
skeleton ([peers.md](peers.md)), and the scenes roster.json's
`checkpoints` family carries for them (`record_forms`)."""

from __future__ import annotations

import functools

import checkpoints as CP
import roster as R
import skeleton_cuts as SC
import storage as S
import keygraph as kg
import units
from events import h


def _votes(r, k, who) -> None:
    """Each of `who` votes for checkpoint `k`, by an anchor and, with its
    pseudonym, an acknowledgement after it."""
    for w in who:
        p = SC.PSEUDO[w]
        r.anchor(w, f"{w} votes ({k})")
        r.sync(w, p)
        r.request(p, S.ack_body(), f"{p} votes ({k})", view=r.hist.view[p] | r.hist.view[w])
        r.sync(*r.everyone())


def _space(prefix: str) -> S.StorageRoster:
    r = S.StorageRoster("P", prefix)
    CP.attach(r)
    r.root("P0")
    r.sync("P", "P0")
    return r


def admitted(prefix: str, uses=None):
    """P checkpoints; P grants B administer and B1 enrols B's slot; P
    checkpoints again, its record in the form `uses` names."""
    r = _space(prefix)
    c1, _ = SC.make_cut(r, "P", "P0", "P checkpoints (1)")
    r.sync(*r.everyone())
    _votes(r, 1, ("P",))
    rb, _ = r.grant_admin("P", "P0", "B", "P grants B administer")
    r.sync(*r.everyone())
    r.enrol("B1", "B", rb, 0, "B1 enrols")
    r.sync(*r.everyone())
    c2, _ = SC.make_cut(r, "P", "P0", "P checkpoints (2)", uses=uses)
    r.sync(*r.everyone())
    return r, [c1, c2]


def enrolled(prefix: str, uses=None):
    """P grants B administer; P checkpoints, B's slot not yet enrolled; B
    votes and B1 enrols B's slot after the checkpoint; P checkpoints
    again."""
    r = _space(prefix)
    rb, _ = r.grant_admin("P", "P0", "B", "P grants B administer")
    r.sync(*r.everyone())
    c1, _ = SC.make_cut(r, "P", "P0", "P checkpoints (1)")
    r.sync(*r.everyone())
    _votes(r, 1, ("P",))
    r.anchor("B", "B votes (1)")
    r.sync(*r.everyone())
    r.enrol("B1", "B", rb, 0, "B1 enrols after the checkpoint")
    r.sync(*r.everyone())
    r.request("B1", S.ack_body(), "B1 votes (1)", view=r.hist.view["B1"] | r.hist.view["B"])
    r.sync(*r.everyone())
    c2, _ = SC.make_cut(r, "P", "P0", "P checkpoints (2)", uses=uses)
    r.sync(*r.everyone())
    return r, [c1, c2]


def raised(prefix: str, uses=None):
    """P grants A administer, A1 enrols; P checkpoints and both vote; P
    lowers A to write and raises it to administer again, and A2 enrols A's
    new slot; P checkpoints again."""
    r = _space(prefix)
    ra, _ = r.grant_admin("P", "P0", "A", "P grants A administer")
    r.sync(*r.everyone())
    r.enrol("A1", "A", ra, 0, "A1 enrols")
    r.sync(*r.everyone())
    c1, _ = SC.make_cut(r, "P", "P0", "P checkpoints (1)")
    r.sync(*r.everyone())
    _votes(r, 1, ("P", "A"))
    r.named("P", "P0", "P lowers A to write",
            [R.Change(R.CHANGE, r.member("A"), level=R.WRITE)], lower=r.admin_slot["A"])
    r.sync(*r.everyone())
    rr, _ = r.named("P", "P0", "P raises A to administer again",
                    [R.Change(R.CHANGE, r.member("A"), level=R.ADMINISTER, rank=S.MAX_RANK)],
                    grants=["A"])
    r.sync(*r.everyone())
    r.enrol("A2", "A", rr, 0, "A2 enrols A's new slot")
    r.sync(*r.everyone())
    c2, _ = SC.make_cut(r, "P", "P0", "P checkpoints (2)", uses=uses)
    r.sync(*r.everyone())
    return r, [c1, c2]


def heard(prefix: str, uses=None):
    """P grants A and B administer at its rank, each enrolled; P
    checkpoints and all vote; B removes A, its senior, after the
    checkpoint; P checkpoints again, and that checkpoint hears A."""
    r = _space(prefix)
    for who, p in (("A", "A1"), ("B", "B1")):
        made, _ = r.grant_admin("P", "P0", who, f"P grants {who} administer", rank=S.MAX_RANK)
        r.sync(*r.everyone())
        r.enrol(p, who, made, 0, f"{p} enrols")
        r.sync(*r.everyone())
    c1, _ = SC.make_cut(r, "P", "P0", "P checkpoints (1)")
    r.sync(*r.everyone())
    _votes(r, 1, ("P", "A", "B"))
    r.remove_admin("B", "B1", "A", "B removes A, its senior")
    r.sync(*r.everyone())
    c2, _ = SC.make_cut(r, "P", "P0", "P checkpoints (2)", uses=uses)
    r.sync(*r.everyone())
    return r, [c1, c2]


SCENES = {"admitted": admitted, "enrolled": enrolled, "raised": raised, "heard": heard}


def recovery(prefix: str, uses=None):
    """P checkpoints; P grants B administer with `frasil.dormant`, a recovery
    member, and B1 enrols B's slot; P checkpoints again."""
    r = _space(prefix)
    c1, _ = SC.make_cut(r, "P", "P0", "P checkpoints (1)")
    r.sync(*r.everyone())
    _votes(r, 1, ("P",))
    rb, _ = r.named("P", "P0", "P grants B administer, dormant",
                    [r.device_grant("B", R.ADMINISTER, caps=((R.DORMANT, R.EXTENDS),),
                                    rank=S.MAX_RANK)], grants=["B"])
    r.sync(*r.everyone())
    r.enrol("B1", "B", rb, 0, "B1 enrols")
    r.sync(*r.everyone())
    c2, _ = SC.make_cut(r, "P", "P0", "P checkpoints (2)", uses=uses)
    r.sync(*r.everyone())
    return r, [c1, c2]


SECOND_SCENES = {**SCENES, "recovery": recovery}


def left_out(prefix: str, late: bool = False):
    """P checkpoints; P grants A administer at rank 200 and B at 255, A1
    and B1 enrolling their slots; P checkpoints again in the first form,
    which gives A and B no `slot` entry; every administrator votes, so the
    second checkpoint takes effect. With `late`, B1 enrols only after the
    second checkpoint, whose cut carries B's slot with no pseudonym."""
    r = _space(prefix)
    c1, _ = SC.make_cut(r, "P", "P0", "P checkpoints (1)")
    r.sync(*r.everyone())
    _votes(r, 1, ("P",))
    for who, p, rank in (("A", "A1", 200), ("B", "B1", S.MAX_RANK)):
        made, _ = r.grant_admin("P", "P0", who, f"P grants {who} administer", rank=rank)
        r.sync(*r.everyone())
        if who == "B" and late:
            rb = made
            continue
        r.enrol(p, who, made, 0, f"{p} enrols")
        r.sync(*r.everyone())
    c2, _ = SC.make_cut(r, "P", "P0", "P checkpoints (2)", uses=None)
    r.sync(*r.everyone())
    if not late:
        _votes(r, 2, ("P", "A", "B"))
        return r, [c1, c2]
    _votes(r, 2, ("P", "A"))
    r.anchor("B", "B votes (2)")
    r.sync(*r.everyone())
    r.enrol("B1", "B", rb, 0, "B1 enrols after the checkpoint")
    r.sync(*r.everyone())
    r.request("B1", S.ack_body(), "B1 votes (2)", view=r.hist.view["B1"] | r.hist.view["B"])
    r.sync(*r.everyone())
    return r, [c1, c2]


def _claiming(r, slot_of: str, pseudonym: str):
    """A record tamper: the author's entry names `slot_of`'s slot, with
    `pseudonym` enrolled in it."""
    def tamper(record):
        me = r.member("B")
        for m in record["members"]:
            if m["member"] == me:
                m["slot"] = (*r.admin_slot[slot_of], r.hist.device(pseudonym))
        return record
    return tamper


# The first rule, "An author with no slot": B, which the second checkpoint's
# record gives no entry, checkpoints in the second form with feature 4.
AUTHOR_CASES = {
    # By the pseudonym its predecessor's cut enrols in its slot.
    "rightful": dict(pseudonym="B1"),
    # By the pseudonym enrolled in its slot after the predecessor's cut,
    # which carries that slot with none.
    "enrolled_after_cut": dict(pseudonym="B1", late=True),
    # Its cut signed by another administrator's pseudonym, its record naming
    # its own slot.
    "other_pseudonym": dict(pseudonym="P0", tamper=("B", "B1")),
    # A slot an entry of the predecessor's record names.
    "named_slot": dict(pseudonym="P0", tamper=("P", "P0")),
    # A slot of another rank: A's, at 200, signed by A's pseudonym.
    "other_rank": dict(pseudonym="A1", tamper=("A", "A1")),
    # Its own slot, out after the predecessor.
    "out_slot": dict(pseudonym="B1", tamper=("B", "B1"), disown=True),
}


def author_case(prefix: str, case: dict):
    r, made = left_out(prefix, case.get("late", False))
    if case.get("disown"):
        r.request("P0", S.disown_body(r.admin_slot["B"]), "P0 disowns B's administrator slot",
                  view=r.hist.view["P0"] | r.hist.view["P"])
        r.sync(*r.everyone())
    kw = {}
    if case.get("tamper"):
        kw["tamper"] = _claiming(r, *case["tamper"])
    c3, _ = SC.make_cut(r, "B", case["pseudonym"], "B checkpoints (3)",
                        uses=(CP.FEATURE_SLOTS,), **kw)
    r.sync(*r.everyone())
    return r, made + [c3]


def claimed(prefix: str):
    """The rightful case, its third checkpoint in effect: every
    administrator votes."""
    r, made = author_case(prefix, AUTHOR_CASES["rightful"])
    _votes(r, 3, ("P", "A", "B"))
    return r, made


# The second rule, "A lowering without a slot": P removes A, for which the
# world holds no slot, with no twin, or with one naming A's slot; or, after
# an event that grants C administer with the twin of that grant and removes
# A, which an administer change does not share (AdminAlone), with no twin;
# in the world of the rightful third checkpoint, whose record uses feature 4, and
# in the world of the first-form one before it, with no twin and with one
# naming A's slot of the cut, which no entry names.
def lowering(prefix: str, world: str, how: str):
    r, made = claimed(prefix) if world == "second" else left_out(prefix)
    if how == "twin":
        e, _ = r.remove_admin("P", "P0", "A", "P removes A, naming a twin")
    elif how == "after_shared":
        shared, _ = r.named("P", "P0", "P grants C administer and removes A",
                            [r.device_grant("C", R.ADMINISTER),
                             R.Change(R.REMOVE, r.member("A"))], grants=["C"])
        r.sync(*r.everyone())
        e = r.act("P", [R.Change(R.REMOVE, r.member("A"))], "P removes A")
        r.sync(*r.everyone())
        return r, made, {"shared": shared, "removal": e}
    else:
        e = r.act("P", [R.Change(R.REMOVE, r.member("A"))], "P removes A")
    r.sync(*r.everyone())
    return r, made, {"removal": e}


def removal(prefix: str, uses):
    """P checkpoints alone; P grants B administer and B1 enrols; P
    checkpoints again, in the form `uses` names, and the checkpoint waits for
    B; P removes B, which excuses it; P grants B administer once more."""
    r = _space(prefix)
    c1, _ = SC.make_cut(r, "P", "P0", "P checkpoints (1)")
    r.sync(*r.everyone())
    _votes(r, 1, ("P",))
    rb, _ = r.grant_admin("P", "P0", "B", "P grants B administer")
    r.sync(*r.everyone())
    r.enrol("B1", "B", rb, 0, "B1 enrols")
    r.sync(*r.everyone())
    c2, _ = SC.make_cut(r, "P", "P0", "P checkpoints (2)", uses=uses)
    r.sync(*r.everyone())
    r.request("P0", S.ack_body(), "P0 votes (2)", view=r.hist.view["P0"] | r.hist.view["P"])
    r.sync(*r.everyone())
    e, _ = r.remove_admin("P", "P0", "B", "P removes B")
    r.sync(*r.everyone())
    again, _ = r.grant_admin("P", "P0", "B", "P grants B administer again")
    r.sync(*r.everyone())
    return r, [c1, c2], {"removal": e, "again": again}


def _rewrite(change):
    def tamper_plain(plain):
        value = R.uncbor(plain)
        change(value)
        return R.cbor(value)
    return tamper_plain


def _set(key, value):
    return lambda v: v.__setitem__(key, value)


def _bytes_previous(v):
    v[R.R_PREVIOUS] = v[R.R_PREVIOUS][0]


# Records of the second checkpoint of `admitted`, written in the second
# form and then changed: each class reading the record gives, and the
# checkpoint's verdict.
FORM_REFUSALS = {
    "uses_with_bytes_previous": _bytes_previous,
    "array_previous_without_uses": lambda v: v.pop(R.R_USES),
    "uses_empty": _set(R.R_USES, []),
    "uses_unsorted": _set(R.R_USES, [4, 4]),
    "uses_zero": _set(R.R_USES, [0, 4]),
    # A feature this implementation gives no meaning in a record: held, and
    # with key 3 an array no step runs.
    "uses_for_tests": _set(R.R_USES, [4, 65535]),
    "uses_for_tests_bytes_previous": lambda v: (v.__setitem__(R.R_USES, [65535]),
                                                _bytes_previous(v)),
}


def refused(prefix: str, change):
    r = _space(prefix)
    c1, _ = SC.make_cut(r, "P", "P0", "P checkpoints (1)")
    r.sync(*r.everyone())
    _votes(r, 1, ("P",))
    rb, _ = r.grant_admin("P", "P0", "B", "P grants B administer")
    r.sync(*r.everyone())
    r.enrol("B1", "B", rb, 0, "B1 enrols")
    r.sync(*r.everyone())
    c2, _ = SC.make_cut(r, "P", "P0", "P checkpoints (2)", uses=(CP.FEATURE_SLOTS,),
                        tamper_plain=_rewrite(change))
    r.sync(*r.everyone())
    return r, [c1, c2]


def first_with_feature(prefix: str):
    """A first checkpoint whose record uses feature 4: Malformed."""
    r = _space(prefix)
    c1, _ = SC.make_cut(r, "P", "P0", "P checkpoints (1)",
                        tamper_plain=_rewrite(_set(R.R_USES, [4])))
    r.sync(*r.everyone())
    return r, [c1]


def _slots(r, rec: dict) -> dict:
    return {r.hist.key_name(m["member"][1]):
            None if m["slot"] is None else [h(m["slot"][0]), m["slot"][1], r.name(m["slot"][2]),
                                            h(m["slot"][3])]
            for m in rec["members"] if m["member"][0] == R.DEVICE and m["level"] == R.ADMINISTER}



def _read_class(data: bytes) -> str:
    try:
        R.read_record(data)
    except R.SpecError as error:
        return error.error
    return "valid"


def history_vector(prefix: str, built) -> dict:
    """A history's events, each checkpoint's record, its reading, its cut's
    standing entries, and the verdicts and chain of a replica that kept
    everything; with the verdicts of the roster events `built` names."""
    r, made, *rest = built
    events_of = rest[0] if rest else {}
    ctx = CP.Ctx(r.log, r.keyring(), objects=r.objects, skeleton=True)
    world = CP.judge(ctx, set(r.log.events))
    pctx = SC.PCtx(r.log)
    out = []
    for c in made:
        rec = ctx.record(c)
        cut = r.twin_names[c]
        d = ctx.checkpoint(c)
        plain = units.read_object(r.objects[d.part["locator"]], r.log.id,
                                  ctx.keys.rotations[c], d.part["locator"], record=True,
                                  self_ref=kg.self_ref(r.log.events[c].author,
                                                       r.log.events[c].seq))
        entry = {"checkpoint": r.name(c), "cut": r.name(cut), "record": h(plain),
                 "read": _read_class(plain)}
        if isinstance(rec, dict):
            entry["slots"] = _slots(r, rec)
            entry["heard"] = sorted(r.hist.key_name(d_) for d_ in rec["heard"])
        body = pctx.body(cut)
        # A cut whose body does not read has no standing entries to show.
        entry["standing"] = None if body is None else [
            [h(x["slot"][0]), x["slot"][1], r.name(x["slot"][2]), x["order"], x["dormant"]]
            for x in body["standing"]]
        entry["verdict"] = "valid" if world.status[c][0] else world.status[c][1]
        out.append(entry)
    vec = {"history_prefix": prefix, "events": r.hist.describe(), "checkpoints": out,
           "chain": [r.name(c) for c in world.chain]}
    if events_of:
        vec["verdicts"] = {name: {"event": r.name(i),
                                  "verdict": "valid" if world.status[i][0] else world.status[i][1]}
                           for name, i in events_of.items()}
    return vec


def scene_vector(prefix: str, scene, uses=None) -> dict:
    return history_vector(prefix, scene(prefix, uses))


@functools.lru_cache(maxsize=None)
def record_form_vectors(prefix: str) -> dict:
    """roster.json's `checkpoints` family, `record_forms`. Built once for a
    prefix: the self-test reads the same histories the file carries."""
    second = (CP.FEATURE_SLOTS,)
    return {
        # The first form with a predecessor gives each administrator the
        # predecessor's `slot` entry, unchanged, and its cut no standing
        # entry for a heard member.
        "first_form": {name: scene_vector(f"{prefix}/first/{name}", scene)
                       for name, scene in SCENES.items()},
        # The second form with feature 4 reads the skeleton after the
        # predecessor's cut.
        "second_form": {name: scene_vector(f"{prefix}/second/{name}", scene, second)
                        for name, scene in SECOND_SCENES.items()},
        "author_with_no_slot": {
            name: history_vector(f"{prefix}/author/{name}",
                                 author_case(f"{prefix}/author/{name}", case))
            for name, case in AUTHOR_CASES.items()},
        # The rule holds in a world whose record uses feature 4 alone.
        "lowering_without_slot": {
            f"{world}_form_{how}": history_vector(
                f"{prefix}/lowering/{world}/{how}",
                lowering(f"{prefix}/lowering/{world}/{how}", world, how))
            for world, how in (("second", "no_twin"), ("second", "twin"),
                               ("second", "after_shared"), ("first", "no_twin"),
                               ("first", "twin"))},
        "refused": {
            **{name: history_vector(f"{prefix}/refused/{name}",
                                    refused(f"{prefix}/refused/{name}", change))
               for name, change in FORM_REFUSALS.items()},
            "feature_without_predecessor": history_vector(
                f"{prefix}/refused/first", first_with_feature(f"{prefix}/refused/first")),
        },
        "removal": {
            "second_form": history_vector(f"{prefix}/removal/second",
                                          removal(f"{prefix}/removal/second", second)),
        },
    }


def self_test() -> None:
    vectors = record_form_vectors("checkpoints/record-forms")
    for name, x in vectors["second_form"].items():
        assert all(c["verdict"] == "valid" for c in x["checkpoints"]), (name, x["checkpoints"])
    want = {"rightful": "valid", "enrolled_after_cut": "valid",
            "other_pseudonym": "BadCheckpoint", "named_slot": "BadTwin",
            "other_rank": "BadCheckpoint", "out_slot": "BadTwin"}
    assert set(want) == set(AUTHOR_CASES)
    for name, x in vectors["author_with_no_slot"].items():
        assert x["checkpoints"][-1]["verdict"] == want[name], (name, x["checkpoints"][-1])
    for name in ("rightful", "enrolled_after_cut"):
        x = vectors["author_with_no_slot"][name]["checkpoints"]
        # The second record gives B no entry; the third, B's, gives it its slot.
        assert x[1]["slots"]["B"] is None and x[2]["slots"]["B"] is not None, (name, x)
    lowered = vectors["lowering_without_slot"]
    for name, verdict in (("second_form_no_twin", "valid"), ("second_form_twin", "UnexpectedTwin"),
                          ("first_form_no_twin", "TwinRequired"),
                          ("first_form_twin", "BadTwin")):
        assert lowered[name]["verdicts"]["removal"]["verdict"] == verdict, name
    x = lowered["second_form_after_shared"]
    assert (x["verdicts"]["shared"]["verdict"], x["verdicts"]["removal"]["verdict"]) \
        == ("AdminAlone", "valid"), x["verdicts"]
    for name in FORM_REFUSALS:
        held = name.startswith("uses_for_tests")
        assert vectors["refused"][name]["checkpoints"][-1]["read"] == (
            "ExtensionRequired" if held else "Malformed"), name
    assert not R.FIRST_FORM_ONLY
    model_check(range(1, 3))


# ---------------------------------------------------------------------------
# The model check: random histories of an administrator skeleton whose
# proposers write either form, judged by this reference and by a judge that
# reads only the first form (`R.FIRST_FORM_ONLY`).

FIRST, AGAIN = {"A": "A1", "B": "B1", "C": "C1"}, {"A": "A2", "B": "B2", "C": "C2"}
RANKS = (S.MAX_RANK, 200, 100)
LEFT_OUT = 0.7  # the fraction of random histories that start as `left_out` does


def _judged(r, old: bool = False):
    """The verdicts, chain and records of a replica that kept everything; by
    the judge that reads the first form alone with `old`."""
    before = R.FIRST_FORM_ONLY
    R.FIRST_FORM_ONLY = old
    try:
        ctx = CP.Ctx(r.log, r.keyring(), objects=getattr(r, "objects", {}), skeleton=True)
        world = CP.judge(ctx, set(r.log.events))
        records = {c: ctx.record(c) for c in r.checkpoints}
        return ctx, world, dict(world.status), records
    finally:
        R.FIRST_FORM_ONLY = before


class _Model:
    def __init__(self, seed: int):
        import random
        self.rng = random.Random(seed)
        self.r = r = _space(f"record-forms/model/{seed}")
        self.pseudonym = {"P": "P0"}
        self.rank = {"P": S.MAX_RANK}
        self.granted = {}            # device -> the roster event that made its newest slot
        self.unenrolled = set()
        self.raised = set()          # devices given a slot a second time
        self.gone = set()
        self.form = {}               # checkpoint -> "old" or "updated"
        self.twinless = []           # lowerings signed with no twin
        self.waited = 0              # lowerings a waiting checkpoint held back
        self.disowned = []           # slots disowned before a twinless lowering
        self.left_in = []            # slots such a lowering left in
        self.own_checkpoints = 0
        self.n = 0
        # How readily an administrator with no slot entry checkpoints itself,
        # rather than being lowered.
        self.claim_rate = self.rng.choice((0.6, 0.15))
        # Histories that leave a slot in where "Repair" disowns it, drawn
        # apart so that the rest of a history is as its seed gives it.
        self.keep_slots = random.Random(f"keep/{seed}").random() < 0.3
        # Histories where one of A and B enrols only after the cut of the
        # first-form checkpoint that leaves it out, so that its cut carries
        # the slot with no pseudonym ("An author with no slot"), drawn apart
        # as `keep_slots` is.
        late = random.Random(f"late/{seed}")
        self.enrols_late = late.choice(("A", "B")) if late.random() < 0.35 else None
        self.waiting, self.records, self._now = [], {}, None
        self.slotless = []
        if self.rng.random() < LEFT_OUT:
            self.leave_out()

    def leave_out(self) -> None:
        """A checkpoint in effect; P grants A and B administer, each
        enrolling, `enrols_late` only after the next cut; a proposer
        checkpoints in the first form, whose record gives A and B no `slot`
        entry, and every administrator votes, so that it takes effect."""
        r = self.r
        self.propose("P", False)
        self.sync()
        for who, rank in (("A", 200), ("B", self.rng.choice((S.MAX_RANK, 200)))):
            made, _ = r.grant_admin("P", "P0", who, self.label(f"P grants {who} administer"),
                                    rank=rank)
            self.sync()
            self.rank[who], self.granted[who] = rank, made
            if who != self.enrols_late:
                r.enrol(FIRST[who], who, made, 0, self.label(f"{FIRST[who]} enrols"))
                self.sync()
                self.pseudonym[who] = FIRST[who]
        self.propose("P", True)
        self.sync()
        late = self.enrols_late
        if late is not None:
            r.enrol(FIRST[late], late, self.granted[late], 0, self.label(f"{FIRST[late]} enrols"))
            self.sync()
            self.pseudonym[late] = FIRST[late]
        for w in ("P", "A", "B"):
            r.anchor(w, self.label(f"{w} votes"))
            r.sync(w, self.pseudonym[w])
            r.request(self.pseudonym[w], S.ack_body(), self.label(f"{self.pseudonym[w]} votes"),
                      view=r.hist.view[self.pseudonym[w]] | r.hist.view[w])
            self.sync()

    def follow(self, by: str) -> None:
        """`by`'s pseudonym follows what `by` holds before it signs a twin:
        it syncs and acknowledges, so that the twin cites skeleton events
        of the world its roster event is in (peers.md, "Skeleton cuts")."""
        r, p = self.r, self.pseudonym[by]
        r.sync(by, p)
        r.request(p, S.ack_body(), self.label(f"{p} acknowledges"),
                  view=r.hist.view[p] | r.hist.view[by])
        r.sync(by, p)

    def label(self, what: str) -> str:
        self.n += 1
        return f"{what} ({self.n})"

    def sync(self) -> None:
        self.r.sync(*self.r.everyone())

    def world(self):
        ctx, world, _, _ = _judged(self.r)
        return ctx, world

    def level(self, sp, who):
        st = sp.roster.get(self.r.member(who))
        return st.level if st is not None and st.present else None

    def admins(self, sp) -> list:
        return sorted(w for w in ("P", "A", "B", "C")
                      if w not in self.gone and self.level(sp, w) == R.ADMINISTER)

    def signs(self, sp, who) -> bool:
        """Whether `who`'s pseudonym is bound to it in the world, so that a
        twin it signs passes."""
        p = self.pseudonym.get(who)
        if p is None or who in self.unenrolled or sp.storage is None:
            return False
        sp.storage.space = sp
        return sp.storage.device_of(self.r.hist.device(p)) == self.r.hist.device(who)

    def slot_of(self, sp, who):
        tv = sp.storage
        tv.space = sp
        d = self.r.hist.device(who)
        found = [s_ for s_ in tv.sk.slots if tv.slot_device(s_) == d]
        return found

    def _no_entry(self, rec, who) -> bool:
        """Whether record `rec` holds `who` at administer with no `slot`
        entry."""
        if not isinstance(rec, dict):
            return False
        return any(m["member"] == self.r.member(who) and m["level"] == R.ADMINISTER
                   and m["slot"] is None for m in rec["members"])

    @staticmethod
    def _need(slot, feature: bool):
        """What a lowering asks for in a world: a twin lowering `slot`; no
        twin ("none") where the world's record uses feature 4 and no slot is
        made for the device; or nothing that passes ("no twin passes")."""
        if slot is not None:
            return slot
        return "none" if feature else "no twin passes"

    def _asks(self, c, who):
        """What waiting checkpoint `c`'s world asks of a lowering of `who`:
        by the slot its record's entry names, or with no entry by its form;
        as the world in effect where the record does not hold `who` at
        administer."""
        rec = self.records.get(c)
        entry = None if not isinstance(rec, dict) else next(
            (m for m in rec["members"] if m["member"] == self.r.member(who)), None)
        if entry is None or entry["level"] != R.ADMINISTER:
            return self._now
        slot = None if entry["slot"] is None else tuple(entry["slot"][:3])
        return self._need(slot, CP.FEATURE_SLOTS in rec.get("uses", ()))

    def _disown_unnamed(self, sp, by: str, who: str) -> None:
        """roster.md, 3.15.7, "Repair": before a lowering with no twin, `by`'s
        pseudonym disowns each slot of the world's cut that is in and that no
        entry of its record names, unless another administrator still has no
        slot in the world; it leaves out one of a higher rank than its own.
        With `keep_slots`, the history leaves them in, so that the peer's
        stability set can be read with such a slot in it."""
        r = self.r
        if any(not self.slot_of(sp, w) for w in self.admins(sp) if w != who):
            return
        cut = r.twin_names[sp.base["id"]]
        body = SC.PCtx(r.log).body(cut)
        named = {tuple(m["slot"][:3]) for m in sp.base["record"]["members"]
                 if m["slot"] is not None}
        tv = sp.storage
        tv.space = sp
        unnamed = [x for x in body["slots"] if x["slot"] not in named
                   and tv.sk.merged.get(x["slot"], {}).get("in")
                   and x["rank"] <= self.rank[by]]
        if not unnamed:
            return
        if self.keep_slots:
            self.left_in.extend(x["slot"] for x in unnamed)
            return
        p = self.pseudonym[by]
        self.follow(by)
        for x in unnamed:
            r.request(p, S.disown_body(x["slot"]), self.label(f"{p} disowns a slot of the cut"),
                      view=r.hist.view[p] | r.hist.view[by])
            r.sync(by, p)
            self.disowned.append(x["slot"])

    def step(self) -> None:
        r, rng = self.r, self.rng
        ctx, world = self.world()
        sp = world.space
        admins = self.admins(sp)
        signers = [w for w in admins if self.signs(sp, w)]
        waiting = [c for c in r.checkpoints if world.status.get(c, (False,))[0]
                   and c not in world.chain]
        self.waiting = waiting
        self.records = {c: ctx.record(c) for c in waiting}
        # An administrator the record in effect gives no slot, enrolled in
        # a slot of its cut that no entry names, checkpoints itself.
        slotless = [w for w in admins if w not in signers and w not in self.unenrolled
                 and w in self.pseudonym and world.chain]
        # So does `enrols_late`, whose pseudonym the skeleton after the cut
        # binds, while the record in effect gives it no `slot` entry.
        late = self.enrols_late
        if late in admins and late not in slotless and late not in self.unenrolled \
                and world.chain and self._no_entry(ctx.record(world.chain[-1]), late):
            slotless.append(late)
        self.slotless = slotless
        if slotless and not waiting and rng.random() < self.claim_rate:
            self.propose(rng.choice(slotless), False)
            self.own_checkpoints += 1
            self.sync()
            return
        op = rng.random()
        if op < 0.18:
            new = [w for w in ("A", "B", "C") if r.member(w) not in sp.roster
                   and w not in self.gone]
            if new and signers:
                by, who = rng.choice(signers), rng.choice(new)
                rank = rng.choice([k for k in RANKS if k <= self.rank[by]])
                self.follow(by)
                made, _ = r.grant_admin(by, self.pseudonym[by], who,
                                        self.label(f"{by} grants {who} administer"), rank=rank)
                self.rank[who], self.granted[who] = rank, made
                self.unenrolled.add(who)
        elif op < 0.32:
            if self.unenrolled:
                who = rng.choice(sorted(self.unenrolled))
                p = AGAIN[who] if who in self.raised else FIRST[who]
                r.enrol(p, who, self.granted[who], 0, self.label(f"{p} enrols"))
                self.pseudonym[who] = p
                self.unenrolled.discard(who)
        elif op < 0.46:
            self.lower(sp, admins, signers, rng.random() < 0.5)
        elif op < 0.54:
            writers = [w for w in ("A", "B") if w not in self.raised and w not in self.gone
                       and self.level(sp, w) == R.WRITE]
            if writers and signers:
                who = rng.choice(writers)
                by = rng.choice([w for w in signers if self.rank[w] >= self.rank[who]] or [None])
                if by is not None:
                    self.follow(by)
                    made, _ = r.named(by, self.pseudonym[by],
                                      self.label(f"{by} raises {who} to administer"),
                                      [R.Change(R.CHANGE, r.member(who), level=R.ADMINISTER,
                                                rank=self.rank[who])], grants=[who])
                    self.granted[who] = made
                    self.raised.add(who)
                    self.unenrolled.add(who)
        elif op < 0.78:
            enrolled = [w for w in admins if w not in self.unenrolled and w in self.pseudonym]
            # A client proposes while no valid checkpoint waits to take
            # effect (roster.md, 3.15.7 Clients).
            if enrolled and not waiting:
                old = rng.random() < 0.35
                if rng.random() < 0.15 and len(enrolled) > 1:
                    # Two administrators propose at once, each on its own view.
                    for by in rng.sample(enrolled, 2):
                        self.propose(by, old)
                else:
                    self.propose(rng.choice(enrolled), old)
        else:
            for w in admins:
                r.anchor(w, self.label(f"{w} writes"))
                p = self.pseudonym.get(w)
                if p is not None and w not in self.unenrolled:
                    r.sync(w, p)
                    r.request(p, S.ack_body(), self.label(f"{p} acknowledges"),
                              view=r.hist.view[p] | r.hist.view[w])
        self.sync()

    def propose(self, by: str, old: bool) -> None:
        c, _ = SC.make_cut(self.r, by, self.pseudonym[by], self.label(f"{by} checkpoints"),
                           **({"uses": None} if old else {}))
        self.form[c] = "old" if old else "updated"
        # Its author votes for it with its pseudonym too (peers.md, "The
        # administrator's duties").
        p = self.pseudonym[by]
        self.r.sync(by, p)
        self.r.request(p, S.ack_body(), self.label(f"{p} votes"),
                       view=self.r.hist.view[p] | self.r.hist.view[by])

    def lower(self, sp, admins, signers, remove: bool) -> None:
        r, rng = self.r, self.rng
        targets = [w for w in admins if w != "P"]
        if not targets or not signers:
            return
        slotless = [w for w in self.slotless if w in targets]
        who = rng.choice(slotless if slotless and rng.random() < 0.6 else targets)
        by = rng.choice([w for w in signers if w != who and self.rank[w] >= self.rank[who]]
                        or [None])
        if by is None:
            return
        change = R.Change(R.REMOVE, r.member(who)) if remove \
            else R.Change(R.CHANGE, r.member(who), level=R.WRITE)
        what = "removes" if remove else "lowers"
        slots = self.slot_of(sp, who)
        lowered = (r.admin_slot[who] if r.admin_slot.get(who) in slots else slots[0]) \
            if slots else None
        feature = sp.base is not None and CP.FEATURE_SLOTS in sp.base["record"].get("uses", ())
        if lowered is None and not feature:
            return  # no twin it could sign passes, and none is due
        self._now = self._need(lowered, feature)
        # roster.md, 3.15.7, "A lowering while a checkpoint waits": the
        # event follows each valid checkpoint waiting in `by`'s view, and is
        # signed only when each such checkpoint's world asks the same twin,
        # or none, as the world in effect.
        if any(self._asks(c, who) != self._now for c in self.waiting
               if c in r.hist.view[by]):
            self.waited += 1
            return
        if lowered is not None:
            self.follow(by)
            r.named(by, self.pseudonym[by], self.label(f"{by} {what} {who}"), [change],
                    lower=lowered)
        else:
            self._disown_unnamed(sp, by, who)
            e = r.act(by, [change], self.label(f"{by} {what} {who}, no slot"))
            self.twinless.append(e)
        if remove:
            self.gone.add(who)
            self.unenrolled.discard(who)


def check_history(seed: int, steps: int = 20) -> dict:
    """Properties of section 2.8's two forms over one random history:

    1. replicas that kept everything, forgot or started from a checkpoint
       agree on every verdict and `slot` entry (skeleton_cuts.check_replicas);
       no cut is in effect at the peer while its checkpoint waits at
       replicas, but for the votes of administrators its record gives no
       `slot` entry, which a first-form record after a predecessor leaves
       out (counted as `peer_ahead_slotless`);
    2. the judge that reads only the first form agrees with this one on
       every final verdict, or holds the event; an event that does not
       follow a checkpoint in effect here that it holds, `Late` here, it
       judges in the world before that checkpoint (counted as
       `old_before`);
    3. where every proposer chose its form (`form_for`), no valid record
       gives an administrator no `slot` entry;
    4. an entry "An author with no slot" gives names a slot of the
       predecessor's cut that its record leaves unnamed only for the
       checkpoint's author, enrolled to the pseudonym signing its cut, the
       predecessor's cut enrolling it too or none (counted as
       `claimed_late`), at the author's rank; no two entries name one
       slot;
    5. a slot that is in at the peer, of the cut's or made for a roster
       event the replica holds valid, maps at the replica to no device but
       an administrator;
    6. a checkpoint whose proposer chose its form is never BadCheckpoint,
       and BadTwin only while the peer holds its cut pending;
    7. a lowering signed with no twin, by roster.md, 3.15.7, "A lowering
       while a checkpoint waits", is valid, `Late` or held, never voided
       for its twin (`TwinRequired`, `UnexpectedTwin`, `BadTwin`);
    8. at the peer, a slot that "Repair" disowned before such a lowering
       is out of the stability set once the disown has settled or waited
       T, and one a history left in stays in it while it is in
       (peers.md, 3.14 Stability at the peer)."""
    m = _Model(seed)
    for _ in range(steps):
        m.step()
    r = m.r
    final = set(r.log.events)
    ctx, world, new, records = _judged(r)
    _, old_world, old, _ = _judged(r, old=True)
    out = {"events": len(final), "checkpoints": len(r.checkpoints),
           "second_form": 0, "claimed": 0, "claimed_late": 0, "twinless_valid": 0, "old_held": 0,
           "old_form": sum(v == "old" for v in m.form.values()), "own_checkpoints": m.own_checkpoints,
           "twinless": len(m.twinless), "old_before": 0, "waited": m.waited,
           "disowned": len(m.disowned), "left_in": 0, "released": 0}
    behind = any(not old[c][0] and old[c][1] in CP.HELD for c in world.chain)
    for i, v in new.items():
        o = old.get(i, v)
        if o != v:
            before = behind and v[1] == CP.LATE and o[0]
            assert before or (not o[0] and o[1] in CP.HELD), (
                "2: the old judge decides otherwise", seed, r.name(i), v, o)
            out["old_before" if before else "old_held"] += 1
    pctx = SC.PCtx(r.log)
    pctx_all = CP.peer_ctx(ctx)
    out["cut_pending"] = 0
    for c in r.checkpoints:
        v = new.get(c)
        rec = records[c]
        if m.form.get(c) == "updated":
            # A cut the peer holds pending, its predecessor's cut waiting
            # there for a slot no pseudonym enrols yet, is the one honest
            # BadTwin: replicas count that administrator's device vote.
            pending = v[1] == "BadTwin" and SC.validity(
                pctx_all, CP.twin_of(ctx, c))[1] == "CutPending"
            assert v[1] != "BadCheckpoint" and (v[1] != "BadTwin" or pending), \
                ("6", seed, r.name(c), v)
            out["cut_pending"] += pending
        if v is None or not v[0] or not isinstance(rec, dict):
            continue
        uses = rec.get("uses", ())
        out["second_form"] += CP.FEATURE_SLOTS in uses
        admins = [x for x in rec["members"] if x["member"][0] == R.DEVICE
                  and x["level"] == R.ADMINISTER]
        named = [tuple(x["slot"][:3]) for x in admins if x["slot"] is not None]
        assert len(named) == len(set(named)), ("4: a slot named twice", seed, r.name(c))
        if "old" not in m.form.values():
            assert all(x["slot"] is not None for x in admins), ("3", seed, r.name(c))
        if rec["previous"] is None or CP.FEATURE_SLOTS not in uses:
            continue
        before = records[rec["previous"]]
        p_named = {tuple(x["slot"][:3]) for x in before["members"] if x["slot"] is not None}
        p_cut = {s_["slot"]: s_ for s_ in pctx.body(r.twin_names[rec["previous"]])["slots"]}
        cut_author = r.log.events[r.twin_names[c]].author
        for x in admins:
            if x["slot"] is None or tuple(x["slot"][:3]) not in p_cut \
                    or tuple(x["slot"][:3]) in p_named:
                continue
            s_ = p_cut[tuple(x["slot"][:3])]
            assert x["member"][1] == r.log.events[c].author, ("4: claimed by another", seed)
            assert s_["pseudonym"] is None \
                or r.log.events[s_["pseudonym"]].author == cut_author, ("4: pseudonym", seed)
            assert x["slot"][3] == cut_author, ("4: enrolled", seed)
            assert s_["rank"] == x["rank"], ("4: rank", seed)
            out["claimed"] += 1
            out["claimed_late"] += s_["pseudonym"] is None
    for e in m.twinless:
        v = new.get(e, (False, "Pending"))
        out["twinless_valid"] += bool(v[0])
        assert v[0] or v[1] == CP.LATE or v[1] in CP.HELD, ("7", seed, r.name(e), v)
    sk = SC.skeleton_of(pctx, final)
    lowerings = sk.lowerings()
    # Every lowering seen long ago: it is settled by now at the latest.
    in_set = set(sk.stability_set(({x: {"timeline": 0} for x in lowerings},
                                   {"timeline": 1 << 62}, 1)))
    for s_ in m.disowned:
        assert s_ not in in_set, ("8: a disowned slot holds stability back", seed)
        out["released"] += 1
    for s_ in m.left_in:
        if sk.merged.get(s_, {}).get("in"):
            assert s_ in in_set, ("8: a slot left in is out of the stability set", seed)
            out["left_in"] += 1
    sp = world.space
    if sp.storage is not None:
        tv = sp.storage
        tv.space = sp
        admins = {d for d in sp.administrators()}
        for s_, state in tv.sk.merged.items():
            d = tv.slot_device(s_)
            if s_ not in tv.sk.base_slots:
                # A slot a skeleton event made counts for its device when the
                # roster event it was made for holds.
                maker = tv.roster_of_maker(s_[2])
                if maker is None or not new.get(maker, (False,))[0]:
                    continue
            assert not state["in"] or d is None or d in admins, ("5", seed, r.name(s_[2]))
    out.update(SC.check_replicas(r, final, slotless_ok=True))
    return out


def model_check(seeds, quiet: bool = True) -> dict:
    total: dict = {"histories": 0}
    for seed in seeds:
        res = check_history(seed)
        total["histories"] += 1
        for k, v in res.items():
            if isinstance(v, dict):
                for name, n in v.items():
                    total.setdefault(k, {})[name] = total.get(k, {}).get(name, 0) + n
            else:
                total[k] = total.get(k, 0) + v
        if not quiet:
            print(seed, res, flush=True)
    return total


if __name__ == "__main__":
    import sys
    first = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    print(model_check(range(first, first + count), quiet=False))
