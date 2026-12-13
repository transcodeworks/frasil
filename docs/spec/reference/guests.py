"""Guests (ext-guests.md), protocol 1, written from the specification, independently
of any implementation: the guest preset and its `frasil.nothing-at-rest`
capability, ending a session in one roster event and a session's expiry at
administering devices, the writer's own decision after a leave request
(admission.py's), under a session's expiry, the bounded window and
online-only, which events follow a device's own and the
heartbeat decision, a session with no peer, and what a carve-out's guest
resolves along its grant path. Resolution is roster.py's, which reads
change key 13 itself; the timed rules use clocks.py's estimates."""

from __future__ import annotations

import admission as adm
import clocks
import roster
import spaces
from events import h
from formats import example
from primitives import SpecError

NOTHING_AT_REST = "frasil.nothing-at-rest"   # a narrowing capability
RESERVED_CAPABILITY_PREFIX = "frasil."
SESSION_BYTES = 16
SESSION_LIFETIME_MAX = 2_592_000   # session_lifetime's maximum, 30 days
SESSION_SKEW = 60                  # session_skew (overview.md, "Every timer")


# ---------------------------------------------------------------------------
# The guest preset ("The guest preset").


def preset(keys: adm.DeviceKeys, level: int, session: bytes, *, nothing_at_rest: bool = False,
           expires_at: int | None = None, caps=(), label: str | None = None,
           via: int = roster.VIA_CODE, history: int = roster.WITH_HISTORY) -> adm.RawChange:
    """A device grant with `session`, "with history" unless `history` says "from
    now on", never administer, and the `frasil.nothing-at-rest` capability when
    asked for."""
    assert level in (roster.READ, roster.WRITE) and len(session) == SESSION_BYTES
    all_caps = list(caps) + ([(NOTHING_AT_REST, roster.NARROWS)] if nothing_at_rest else [])
    all_caps.sort(key=lambda c: c[0].encode())
    return adm.guest_grant(keys, level, session, expires_at=expires_at, caps=all_caps or None,
                           label=label, via=via, history=history)


def is_guest(state: roster.State) -> bool:
    return state.present and state.session is not None


def nothing_at_rest(state: roster.State) -> bool:
    return (NOTHING_AT_REST, roster.NARROWS) in state.caps


def end_session(sp: roster.Space, session: bytes) -> list:
    """"Ending a session": the removals of every guest of this session, in
    one event; more than 256 go in several."""
    members = sorted(m for m, s in sp.roster.items() if s.present and s.session == session)
    return [adm.RawChange({0: roster.REMOVE, 1: [m[0], m[1]]}) for m in members]


def session_expiry(expires_at: int | None, first_sight: dict, now: dict) -> str:
    """"Ending a session", at an administering device, for one guest grant in
    force: "Remove" or "Open". A grant without expires_at is never removed
    by clock."""
    return clocks.session_expiry(expires_at, first_sight, now, SESSION_LIFETIME_MAX)


def guest_due(grants: list, now: dict) -> bool:
    """A guest is due when any of its grants in force gives Remove. Each
    grant is {"expires_at": ..., "first_sight": reading}."""
    return any(session_expiry(g["expires_at"], g["first_sight"], now) == "Remove"
               for g in grants)


# ---------------------------------------------------------------------------
# The writer's decision ("The writer's decision").


def may_seal(state: dict, now: dict) -> str:
    """"The writer's decision", in order: whether this device seals a unit, a
    key event, a roster event or an ephemeral message in the space now.
    Anchors (heartbeats) seal nothing and are never held back. No replica
    refuses anything for this: the rule binds the writer alone.
    `session_expires_at` is the earliest expires_at of its grants in force."""
    if state.get("left"):
        return "Left"
    exp = state.get("session_expires_at")
    if exp is not None and clocks.check_expiry(exp, now["wall"], SESSION_LIFETIME_MAX,
                                               SESSION_SKEW) != "ok":
        return "SessionEnded"
    policy = state.get("policy", {})
    if policy.get("bounded_window") is not None:
        followed_at = state.get("followed") or state["admitted"]
        if clocks.bounded_window(followed_at, now, policy["bounded_window"]) == "WindowElapsed":
            return "WindowElapsed"
    if policy.get("online_freshness") is not None:
        if clocks.online_only(state.get("last_sync"), now, policy["online_freshness"]) \
                == "NotOnline":
            return "NotOnline"
    return "MayWrite"


def followers(log, valid, device: bytes) -> dict:
    """"Followed": for each event of `device`, the valid events of other
    devices that hold it in their past. `valid(i)` is the replica's verdict;
    a valid event's author reaches the space at its place. Void, refused
    and forked events do not count."""
    own = [i for i in log.canonical() if log.events[i].author == device]
    out = {}
    for e in own:
        out[e] = [i for i in log.canonical()
                  if i != e and log.events[i].author != device and valid(i)
                  and e in log.anc[i]]
    return out


def followed(log, valid, device: bytes, signed_at: dict, admitted: dict) -> dict:
    """`followed`: this device's reading when it signed its newest event
    that another member follows, and at first its first sight of its own
    admission."""
    rows = [{"follows": e, "valid": True, "member": True, "other": True}
            for e, by in followers(log, valid, device).items() if by and e in signed_at]
    return clocks.acknowledged(signed_at, rows) or admitted


def heartbeat(last_signed: dict, last_heartbeat: dict | None, now: dict, window: int,
              unanswered: bool) -> str:
    """"Heartbeats", in order: "Heartbeat" or "Wait"."""
    return clocks.heartbeat(last_signed, last_heartbeat, now, window, unanswered)


# ---------------------------------------------------------------------------
# Vectors: ext-guests.json.


def _err(function, *args, **kw) -> str:
    try:
        function(*args, **kw)
    except SpecError as error:
        return error.error
    return "accepted"


def _resolve(r, view=None, **kw):
    return adm.AdmissionSpace(r.log, view, keys=r.keyring(), **kw)


def _session_vectors() -> dict:
    """A host, two guests of one session and one of another; the session
    ends in one event; a guest's unit concurrent with it."""
    r = roster.Roster("H", "guests/session")
    s1 = example("guests/session/one")[:16]
    s2 = example("guests/session/two")[:16]
    g1, g2, g3 = (adm.roster_device_keys(r, n) for n in ("G1", "G2", "G3"))
    host = r.hist.device("H")
    grant1 = preset(g1, roster.WRITE, s1, nothing_at_rest=True, expires_at=1_760_014_400,
                    caps=[("drive", roster.EXTENDS)], label="Operator",
                    history=roster.FROM_NOW_ON)
    e1 = adm.admission_event(r, "H", [grant1, preset(g2, roster.READ, s1,
                                                     expires_at=1_760_014_400,
                                                     history=roster.FROM_NOW_ON)],
                             "H admits G1 and G2 (session one)", brk=True,
                             recipients=[(host, r.hist.xwing("H"), True, True),
                                         (g1.device_id, g1.hybrid, True, False),
                                         (g2.device_id, g2.hybrid, False, False)])
    adm.admission_event(r, "H", [preset(g3, roster.WRITE, s2, history=roster.FROM_NOW_ON)],
                        "H admits G3 (session two)",
                        brk=True, recipients=[(host, r.hist.xwing("H"), True, True),
                                              (g3.device_id, g3.hybrid, True, False)])
    r.sync("H", "G1", "G2", "G3")
    u_before = r.unit("G1", "G1 writes before the end")
    heal = r.heal("G1", "G1 heals (a key event)")
    r.sync("H", "G1")
    vg = set(r.hist.view["G1"])
    sp_mid = _resolve(r)
    ends = end_session(sp_mid, s1)
    end = r.act("H", ends, "H ends session one")
    r.hist.view["G1"] = vg
    u_conc = r.unit("G1", "G1 writes, concurrent with the end")
    tries = r.act("G2", [roster.Change(roster.REMOVE, (roster.DEVICE, g2.device_id))],
                  "G2 tries to remove itself", rotation=False)
    sp = _resolve(r)
    out = adm.summary(r, sp)
    out["end_event"] = h(r.log.events[end].signed)
    out["first_admission"] = h(r.log.events[e1].signed)
    out["changes_in_the_end"] = len(ends)
    out["guests"] = {r.member_name(m): {"guest": is_guest(s), "nothing_at_rest":
                                        nothing_at_rest(s)}
                     for m, s in sorted(sp_mid.roster.items()) if s.present}
    assert u_before and heal and u_conc and tries
    return out


def _nothing_at_rest_meet() -> dict:
    """Two administering devices grant one guest concurrently, one asking
    for nothing at rest; the meet keeps the narrowing capability."""
    r = roster.Roster("H", "guests/meet")
    r.hist.view["H"] = set(r.log.events)
    r.grant("H", "K", roster.ADMINISTER, roster.WITH_HISTORY, label="H grants K administer")
    r.sync("H", "K")
    g = adm.roster_device_keys(r, "G")
    s = example("guests/meet/session")[:16]
    r.act("H", [preset(g, roster.WRITE, s, nothing_at_rest=True,
                         history=roster.FROM_NOW_ON)], "H admits G, nothing at rest")
    r.act("K", [preset(g, roster.WRITE, s, history=roster.FROM_NOW_ON)], "K admits G")
    sp = _resolve(r)
    st = sp.roster[(roster.DEVICE, g.device_id)]
    return {"events": adm.summary(r, sp)["events"],
            "capabilities": sorted([n, m] for n, m in st.caps),
            "nothing_at_rest": nothing_at_rest(st)}


W = 1_760_000_000


def _rd(tl, wall, run=1):
    return {"timeline": tl, "wall": wall, "run": run}


def _writer_decisions() -> dict:
    """"The writer's decision" over readings."""
    win = 3600
    rows = []

    def row(desc, state, now):
        rows.append({"description": desc, "state": state, "now": now,
                     "outcome": may_seal(state, now)})

    rd = _rd
    row("no policy", {"policy": {}, "admitted": rd(0, W)}, rd(10, W + 10))
    row("bounded window, followed 59 minutes ago",
        {"policy": {"bounded_window": win}, "admitted": rd(0, W), "followed": rd(0, W)},
        rd(3540, W + 3540))
    row("bounded window, followed an hour ago",
        {"policy": {"bounded_window": win}, "admitted": rd(0, W), "followed": rd(0, W)},
        rd(3600, W + 3600))
    row("bounded window, the wall clock moved forward an hour while off",
        {"policy": {"bounded_window": win}, "admitted": rd(0, W), "followed": rd(0, W)},
        rd(60, W + 3660, 2))
    row("bounded window, no known wall clock, after a restart",
        {"policy": {"bounded_window": win}, "admitted": rd(0, None), "followed": rd(0, None)},
        rd(5, None, 2))
    row("online-only, synced 4 minutes ago",
        {"policy": {"online_freshness": 300}, "admitted": rd(0, W), "last_sync": rd(100, W + 100)},
        rd(340, W + 340))
    row("online-only, synced 5 minutes ago",
        {"policy": {"online_freshness": 300}, "admitted": rd(0, W), "last_sync": rd(100, W + 100)},
        rd(400, W + 400))
    row("online-only, never synced",
        {"policy": {"online_freshness": 300}, "admitted": rd(0, W)}, rd(10, W + 10))
    row("both policies, the window open and the sync stale",
        {"policy": {"bounded_window": win, "online_freshness": 300}, "admitted": rd(0, W),
         "followed": rd(0, W), "last_sync": rd(0, W)}, rd(600, W + 600))
    row("a guest before its session's expiry",
        {"policy": {}, "admitted": rd(0, W), "session_expires_at": W + 3600},
        rd(3599, W + 3599))
    row("a guest at its session's expiry",
        {"policy": {}, "admitted": rd(0, W), "session_expires_at": W + 3600},
        rd(3600, W + 3600))
    row("a guest past its session's expiry",
        {"policy": {}, "admitted": rd(0, W), "session_expires_at": W + 3600},
        rd(3601, W + 3601))
    row("a guest whose wall clock is not known",
        {"policy": {}, "admitted": rd(0, None), "session_expires_at": W + 3600},
        rd(10, None))
    row("a guest whose expires_at is beyond session_lifetime's maximum and session_skew",
        {"policy": {}, "admitted": rd(0, W),
         "session_expires_at": W + 10 + SESSION_LIFETIME_MAX + SESSION_SKEW + 1},
        rd(10, W + 10))
    row("a member that has sent its leave request", {"policy": {}, "admitted": rd(0, W),
                                                     "left": True}, rd(1, W + 1))
    merged = roster.merge_policies([
        {"agent_waiting_period": 259200, "gap_key_timeout": 604800, "bounded_window": 7200,
         "online_freshness": None, "forbid_agents": False},
        {"agent_waiting_period": 259200, "gap_key_timeout": 604800, "bounded_window": 3600,
         "online_freshness": 300, "forbid_agents": False}])
    return {
        "decisions": rows,
        "policy_encodings": {
            "bounded window of an hour": h(spaces.encode_policy({"bounded_window": 3600})),
            "online-only at the default": h(spaces.encode_policy({"online_freshness": 300})),
            "both": h(spaces.encode_policy({"bounded_window": 86400, "online_freshness": 60})),
        },
        "concurrent_policies_merged": merged,
    }


def _session_expiry() -> dict:
    """"Ending a session": session_expiry at and around each bound, and a
    guest due when any of its grants is."""
    exp = W + 3600
    rd = _rd
    rows = []
    for desc, e, first, now in (
            ("before expires_at", exp, rd(0, W), rd(3599, W + 3599)),
            ("at expires_at", exp, rd(0, W), rd(3600, W + 3600)),
            ("after expires_at", exp, rd(0, W), rd(3601, W + 3601)),
            ("no known wall clock, one second before the maximum", exp, rd(0, None),
             rd(SESSION_LIFETIME_MAX - 1, None)),
            ("no known wall clock, at the maximum", exp, rd(0, None),
             rd(SESSION_LIFETIME_MAX, None)),
            ("a wall clock behind expires_at, at the maximum on the timeline",
             W + 2 * SESSION_LIFETIME_MAX, rd(0, W), rd(SESSION_LIFETIME_MAX, W + 10)),
            ("no known wall clock, early", exp, rd(0, None), rd(10, None)),
            ("no expires_at, at the maximum", None, rd(0, W),
             rd(SESSION_LIFETIME_MAX, W + SESSION_LIFETIME_MAX))):
        rows.append({"description": desc, "expires_at": e, "first_sight": first, "now": now,
                     "outcome": session_expiry(e, first, now)})
    now = rd(4000, W + 4000)
    grants = [{"expires_at": W + 86400, "first_sight": rd(0, W)},
              {"expires_at": exp, "first_sight": rd(100, W + 100)}]
    due = {"description": "a guest with two grants in force, one past its expires_at",
           "grants": grants, "now": now,
           "outcomes": [session_expiry(g["expires_at"], g["first_sight"], now) for g in grants],
           "due": guest_due(grants, now)}
    return {"session_lifetime_max": SESSION_LIFETIME_MAX, "decisions": rows, "due": due}


def _followed_vectors() -> dict:
    """"Followed": which events of W another member follows. H follows W's
    first unit; X, removed concurrently, holds W's second unit in its past,
    and its refused unit does not count; W's own later unit follows its
    third, and does not count either."""
    r = roster.Roster("H", "guests/followed")
    r.hist.view["H"] = set(r.log.events)
    r.grant("H", "W", roster.WRITE, roster.WITH_HISTORY, label="H grants W write")
    r.grant("H", "X", roster.WRITE, roster.WITH_HISTORY, label="H grants X write")
    r.sync("H", "W", "X")
    u1 = r.unit("W", "W's first unit")
    r.sync("H", "W")
    h1 = r.unit("H", "H's unit, following W's first")
    r.sync("H", "W")
    u2 = r.unit("W", "W's second unit")
    r.sync("W", "X")
    before = set(r.hist.view["H"])
    x1 = r.unit("X", "X's unit, following W's second")
    r.hist.view["H"] = before
    r.remove("H", "X", "H removes X, concurrently")
    u3 = r.unit("W", "W's third unit")
    u4 = r.unit("W", "W's fourth unit, following its own third")
    sp = _resolve(r)
    valid = lambda i: sp.status[i][0]  # noqa: E731
    w = r.hist.device("W")
    signed_at = {u1: _rd(100, W + 100), u2: _rd(200, W + 200), u3: _rd(300, W + 300),
                 u4: _rd(400, W + 400)}
    admitted = _rd(0, W)
    got = followed(r.log, valid, w, signed_at, admitted)
    assert got == signed_at[u1] and x1 and h1
    by = followers(r.log, valid, w)
    return {"events": adm.summary(r, sp)["events"],
            "device": "W", "admitted": admitted,
            "own_events": [{"event": r.name(e), "signed_at": signed_at.get(e),
                            "followed_by": [r.name(i) for i in by[e]]}
                           for e in r.log.canonical() if e in by and e in signed_at],
            "followed": got}


def _heartbeat_vectors() -> list:
    """"Heartbeats" over readings, under a bounded window of an hour."""
    win = 3600
    rd = _rd
    rows = []
    for desc, last_signed, last_hb, now, unanswered in (
            ("a heartbeat 20 minutes ago", rd(0, W), rd(2400, W + 2400), rd(3600, W + 3600),
             True),
            ("nothing signed for half the window", rd(0, W), None, rd(1800, W + 1800), False),
            ("signed 10 minutes ago, nothing unanswered", rd(1200, W + 1200), None,
             rd(1800, W + 1800), False),
            ("signed 10 minutes ago, another member's anchor unanswered", rd(1200, W + 1200),
             None, rd(1800, W + 1800), True),
            ("a heartbeat half a window ago, nothing signed since", rd(0, W), rd(0, W),
             rd(1800, W + 1800), False)):
        rows.append({"description": desc, "window": win, "last_signed": last_signed,
                     "last_heartbeat": last_hb, "now": now, "unanswered": unanswered,
                     "outcome": heartbeat(last_signed, last_hb, now, win, unanswered)})
    return rows


def _offgrid_vectors() -> dict:
    """"A session with no peer": content made a space on the host's device,
    and a guest admitted by code over a nearby connection."""
    r = roster.Roster("host", "guests/offgrid")
    guest = adm.roster_device_keys(r, "guest")
    host = r.hist.device("host")
    session = example("guests/offgrid/session")[:16]
    channel = example("guests/offgrid/exporter")
    offer = adm.encode_offer(roster.WRITE, roster.FROM_NOW_ON, label="Guest",
                             caps=[(NOTHING_AT_REST, roster.NARROWS)], session=session)
    joiner = adm.Joiner(adm.CTX_SPACE, example("guests/offgrid/request")[:16], 1_760_000_900,
                        example("guests/offgrid/eph-j"), example("guests/offgrid/nonce-j"),
                        "Sam's laptop", keys=guest, channel=channel)
    appr = adm.Approver(host, adm.CTX_SPACE, r.id, r.log.heads(r.hist.view["host"]), offer,
                        "Ada's space", example("guests/offgrid/eph-i"),
                        example("guests/offgrid/nonce-i"), channel=channel)
    resp = appr.on_request(joiner.start(), 1_760_000_100, adm.eseed("guests/offgrid/enc-1"))
    jr = joiner.on_response(resp, 1_760_000_110, adm.eseed("guests/offgrid/enc-2"))
    ar = appr.on_reveal(jr["reveal"], 1_760_000_120)
    g = adm.admission_event(r, "host", [preset(guest, roster.WRITE, session, nothing_at_rest=True,
                                                label="Guest", history=roster.FROM_NOW_ON)],
                            "the host admits the guest", brk=True,
                            recipients=[(host, r.hist.xwing("host"), True, True),
                                        (guest.device_id, guest.hybrid, True, False)])
    r.sync("host", "guest")
    r.unit("guest", "the guest edits")
    r.sync("host", "guest")
    end = r.act("host", end_session(_resolve(r), session), "the host ends the session")
    sp = _resolve(r)
    ev = r.log.events[g]
    own = adm.own_bundle(ev, guest.device_id, guest.hybrid_seed)
    decoded = roster.decode_body(ev, roster.body_key(ev, roster.read_visible(ev),
                                                     own["bundle"]["content"]))
    return {"genesis": h(r.log.events[r.genesis].signed), "space": h(r.id),
            "codes": [ar["code"], jr["code"]],
            "grant_check": _err(adm.check_grant, ev, decoded, r.log, joiner.response, joiner),
            "grant": h(ev.signed), "end": h(r.log.events[end].signed),
            "result": adm.summary(r, sp)}


def _carve_out_vectors() -> dict:
    """"A carve-out's guest": a guest of a carve-out N resolves P's roster
    from the events and body keys its snapshot carries, and judges a P
    member's unit in N."""
    # N's creator C is a writer of P; M is a writer of P only. The same keys
    # sign in both histories.
    p = roster.Roster("PA", "guests/carve/P")
    p.hist.keys["C"] = example("guests/carve/N/C/ed25519")  # the seed N's history gives C
    p.hist.view.setdefault("C", set())
    p.hist.view["PA"] = set(p.log.events)
    p.grant("PA", "C", roster.WRITE, roster.WITH_HISTORY, label="PA grants C write")
    p.grant("PA", "M", roster.WRITE, roster.WITH_HISTORY, label="PA grants M write")
    p.grant("PA", "X", roster.WRITE, roster.WITH_HISTORY, label="PA grants X write")
    p.remove("PA", "X", "PA removes X")
    p.sync("PA", "M", "C")
    n = roster.Roster("C", "guests/carve/N",
                      descriptor=spaces.encode_descriptor(spaces.KIND_CARVE_OUT, p.id))
    assert n.hist.device("C") == p.hist.device("C")
    n.hist.keys["M"] = p.hist.keys["M"]
    n.hist.view.setdefault("M", set())
    guest = adm.roster_device_keys(n, "guest")
    session = example("guests/carve/session")[:16]
    founder = n.hist.device("C")
    first = adm.admission_event(
        n, "C", [roster.Change(roster.GRANT, (roster.SPACE, p.id), roster.WRITE, None, None,
                                roster.WITH_HISTORY, roster.VIA_NONE),
                  preset(guest, roster.WRITE, session, history=roster.FROM_NOW_ON)],
        "N's first update: P at write, the guest from now on", brk=True,
        refs=roster.Roster.heads_ref(p.id, p.log, p.hist.view["C"]),
        recipients=[(founder, n.hist.xwing("C"), True, True),
                    (guest.device_id, guest.hybrid, True, False)])
    n.sync("C", "M", "guest")
    unit = n.unit("M", "M writes in N through P")
    # What a member of both holds, and what the guest receives.
    p_full = adm.AdmissionSpace(p.log, None, keys=p.keyring())
    p_keys = p_full.snapshot_keys([])
    n_full = adm.AdmissionSpace(n.log, None, keys=n.keyring(), spaces_={p.id: p_full})
    n_keys = n_full.snapshot_keys([first])
    p_guest = adm.AdmissionSpace(p.log, None, keys=roster.Keyring({}, dict(p_keys)))
    n_guest = adm.AdmissionSpace(n.log, None, keys=roster.Keyring({first: n.krot[first]},
                                                                   dict(n_keys)),
                                 spaces_={p.id: p_guest})
    n_alone = adm.AdmissionSpace(n.log, None, keys=roster.Keyring({first: n.krot[first]},
                                                                   dict(n_keys)))
    return {
        "P": adm.summary(p, p_guest), "N_with_P": adm.summary(n, n_guest, {p.id: "P"}),
        "N_without_P": adm.summary(n, n_alone)["events"],
        "snapshot_carries": {"N body keys": sorted(n.name(i) for i in n_keys),
                             "P events": [p.name(i) for i in p.log.canonical()],
                             "P body keys": sorted(p.name(i) for i in p_keys)},
        "unit": n.name(unit),
    }


def ext_guests_vectors() -> dict:
    return {
        "parameters": {"nothing_at_rest": NOTHING_AT_REST,
                       "reserved_capability_prefix": RESERVED_CAPABILITY_PREFIX,
                       "session_bytes": SESSION_BYTES,
                       "session_lifetime_max": SESSION_LIFETIME_MAX,
                       "session_skew": SESSION_SKEW},
        "sessions": {**_session_vectors(), "offer_expiry": adm.ext_guests_offer_expiry()},
        "nothing_at_rest_meet": _nothing_at_rest_meet(),
        "session_expiry": _session_expiry(),
        "writer_decisions": _writer_decisions(),
        "followed": _followed_vectors(),
        "heartbeats": _heartbeat_vectors(),
        "off_grid": _offgrid_vectors(),
        "carve_out_guest": _carve_out_vectors(),
    }


def self_test() -> None:
    v = ext_guests_vectors()
    s = v["sessions"]
    ev = s["events"]
    assert ev["H ends session one"] == "valid"
    assert ev["G1 writes before the end"] == "valid"
    assert ev["G1 heals (a key event)"] == "valid"
    assert ev["G1 writes, concurrent with the end"].startswith("RefusedByRemoval")
    assert ev["G2 tries to remove itself"] == "NotAnAdministrator"
    assert s["roster"]["G1"] == "out" and s["roster"]["G2"] == "out"
    assert s["roster"]["G3"]["session"] and s["changes_in_the_end"] == 2
    assert s["guests"]["G1"] == {"guest": True, "nothing_at_rest": True}
    assert s["guests"]["G2"] == {"guest": True, "nothing_at_rest": False}
    assert s["guests"]["H"] == {"guest": False, "nothing_at_rest": False}
    m = v["nothing_at_rest_meet"]
    assert m["nothing_at_rest"] and all(x == "valid" for x in m["events"].values())
    outcomes = [x["outcome"] for x in v["writer_decisions"]["decisions"]]
    assert outcomes == ["MayWrite", "MayWrite", "WindowElapsed", "WindowElapsed",
                        "WindowElapsed", "MayWrite", "NotOnline", "NotOnline", "NotOnline",
                        "MayWrite", "MayWrite", "SessionEnded", "SessionEnded", "SessionEnded",
                        "Left"], outcomes
    se = [x["outcome"] for x in v["session_expiry"]["decisions"]]
    assert se == ["Open", "Remove", "Remove", "Open", "Remove", "Remove", "Open", "Open"], se
    assert v["session_expiry"]["due"]["due"] is True
    assert v["session_expiry"]["due"]["outcomes"] == ["Open", "Remove"]
    fo = v["followed"]
    assert fo["events"]["X's unit, following W's second"].startswith("RefusedByRemoval"), fo
    assert fo["followed"]["timeline"] == 100
    hb = [x["outcome"] for x in v["heartbeats"]]
    assert hb == ["Wait", "Heartbeat", "Wait", "Heartbeat", "Heartbeat"], hb
    og = v["off_grid"]
    assert og["codes"][0] == og["codes"][1] and og["grant_check"] == "accepted"
    assert og["result"]["roster"]["guest"] == "out"
    assert all(x == "valid" for x in og["result"]["events"].values())
    co = v["carve_out_guest"]
    assert co["N_with_P"]["events"][co["unit"]] == "valid"
    assert co["N_without_P"][co["unit"]] == "Pending"
    assert co["P"]["roster"]["X"] == "out"


if __name__ == "__main__":
    self_test()
    print("guests: self-test passed")
