"""Version comparison for the three package ecosystems.

Read VERSION-RULES.md before you change anything here.

Every compare function returns -1 if a < b, 0 if a == b and 1 if a > b.
"""
from __future__ import annotations

import re


# ---------------------------------------------------------------- jsreg (Semantic Versioning 2.0.0)
def _semver_parts(v: str):
    v = v.strip()
    if len(v) >= 2 and v[0] in "vV" and v[1].isdigit():
        v = v[1:]
    v = v.split("+", 1)[0]                      # build metadata is ignored
    core, sep, pre = v.partition("-")
    numbers = tuple(int(x) for x in core.split(".")) if core else ()
    if len(numbers) < 3:                        # tolerate short cores such as "1.2"
        numbers = numbers + (0,) * (3 - len(numbers))
    return numbers, (pre.split(".") if sep else [])


def semver_compare(a: str, b: str) -> int:
    na, pa = _semver_parts(a)
    nb, pb = _semver_parts(b)
    if na != nb:
        return -1 if na < nb else 1
    if not pa and not pb:
        return 0
    if not pa:                                  # a is a release, b is a pre-release
        return 1
    if not pb:
        return -1
    for x, y in zip(pa, pb):
        if x == y:
            continue
        if x.isdigit() and y.isdigit():         # numeric identifiers compare as numbers
            return -1 if int(x) < int(y) else 1
        if x.isdigit() and not y.isdigit():     # numeric identifiers sort before text ones
            return -1
        if y.isdigit() and not x.isdigit():
            return 1
        return -1 if x < y else 1
    if len(pa) == len(pb):
        return 0
    return -1 if len(pa) < len(pb) else 1


# ---------------------------------------------------------------- pyreg (PEP 440 subset)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "rc": 2, "c": 2}
_INF = 10 ** 18


def _pep440_key(v: str):
    s = v.strip().lower()
    epoch = 0
    if "!" in s:
        epoch_str, s = s.split("!", 1)
        epoch = int(epoch_str) if epoch_str.isdigit() else 0
    m = re.match(r"\d+(?:\.\d+)*", s)
    if not m:
        raise ValueError(f"bad pyreg version: {v!r}")
    release = tuple(int(x) for x in m.group(0).split("."))
    while release and release[-1] == 0:         # trailing zeros do not matter
        release = release[:-1]
    rest = s[m.end():]
    pre = None                                  # (rank, number)
    post = None
    dev = None
    while rest:
        if rest[0] in ".-":
            rest = rest[1:]
            continue
        m = re.match(r"(alpha|beta|rc|a|b|c)(\d*)", rest)
        if m:
            pre = (_PRE_RANK[m.group(1)], int(m.group(2) or 0))
            rest = rest[m.end():]
            continue
        m = re.match(r"post(\d*)", rest)
        if m:
            post = int(m.group(1) or 0)
            rest = rest[m.end():]
            continue
        m = re.match(r"dev(\d*)", rest)
        if m:
            dev = int(m.group(1) or 0)
            rest = rest[m.end():]
            continue
        raise ValueError(f"bad pyreg version: {v!r}")
    if dev is not None and pre is None and post is None:
        pre_key = (-1, 0)                       # .dev of a final release sorts first
    elif pre is None:
        pre_key = (3, 0)                        # no pre-release sorts after rc
    else:
        pre_key = pre
    post_key = -1 if post is None else post     # no post-release sorts first
    dev_key = _INF if dev is None else dev      # no dev release sorts last
    return (epoch, release, pre_key, post_key, dev_key), pre, dev


def pep440_compare(a: str, b: str) -> int:
    ka, _, _ = _pep440_key(a)
    kb, _, _ = _pep440_key(b)
    if ka == kb:
        return 0
    return -1 if ka < kb else 1


# ---------------------------------------------------------------- osdeb (Debian versions)
def _deb_parts(v: str):
    s = v.strip()
    epoch = 0
    if ":" in s:
        head, s = s.split(":", 1)
        if head.isdigit():
            epoch = int(head)
        else:                                   # not an epoch; put the colon back
            s = head + ":" + s
    upstream, sep, revision = s.rpartition("-")
    if not sep:
        upstream, revision = s, "0"
    return epoch, upstream, revision


def _deb_order(ch: str | None) -> int:
    if ch is None or ch.isdigit():
        return 0
    if ch == "~":
        return -1
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _deb_vercmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        # leading non-digit parts
        while ((i < len(a) and not a[i].isdigit())
               or (j < len(b) and not b[j].isdigit())):
            ac = _deb_order(a[i] if i < len(a) else None)
            bc = _deb_order(b[j] if j < len(b) else None)
            if ac != bc:
                return -1 if ac < bc else 1
            if i < len(a):
                i += 1
            if j < len(b):
                j += 1
        # leading zeros are insignificant
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        # leading digit parts, compared as numbers
        while i < len(a) and j < len(b) and a[i].isdigit() and b[j].isdigit():
            if first_diff == 0:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1                            # a has the longer digit run
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def deb_compare(a: str, b: str) -> int:
    ea, ua, ra = _deb_parts(a)
    eb, ub, rb = _deb_parts(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _deb_vercmp(ua, ub)
    if c:
        return c
    return _deb_vercmp(ra, rb)


COMPARATORS = {"jsreg": semver_compare, "pyreg": pep440_compare, "osdeb": deb_compare}


def compare(ecosystem: str, a: str, b: str) -> int:
    try:
        return COMPARATORS[ecosystem](a, b)
    except KeyError:
        raise ValueError(f"unknown ecosystem {ecosystem!r}") from None


def is_prerelease(ecosystem: str, v: str) -> bool:
    if ecosystem == "jsreg":
        return bool(_semver_parts(v)[1])
    if ecosystem == "pyreg":
        _, pre, dev = _pep440_key(v)
        return pre is not None or dev is not None
    if ecosystem == "osdeb":
        return "~" in _deb_parts(v)[1]
    raise ValueError(f"unknown ecosystem {ecosystem!r}")


def normalise_name(ecosystem: str, name: str) -> str:
    name = name.strip().lower()
    if ecosystem == "pyreg":
        return re.sub(r"[-_.]+", "-", name)
    return name
