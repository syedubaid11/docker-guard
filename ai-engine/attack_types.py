"""Groups CVEs into plain-English attack types using their CWE code (the type of programming mistake).

These labels are the "answers" the NLP classifier learns to predict from the description text alone.
Generic CWEs (e.g. CWE-20 "improper input validation") say nothing about the attack, so they are left
unlabelled: those are the CVEs where reading the description is actually needed.

Self-check: python attack_types.py
"""

ATTACK_TYPES = {
    "Code execution": [
        77, 78, 94, 95, 96, 98, 434, 502, 917, 1336, 426, 427, 470, 829,
    ],
    "Memory corruption": [
        119, 120, 121, 122, 124, 125, 126, 129, 131, 190, 191, 415, 416, 680, 763, 787, 822, 823, 824, 843, 908,
    ],
    "Injection": [  # SQL, LDAP, XML, header and other injections into a query or document
        74, 89, 90, 91, 93, 113, 611, 643, 776, 943, 1236,
    ],
    "Web attack": [  # attacks through a user's browser or the web request itself
        79, 80, 352, 444, 601, 918, 1021,
    ],
    "Information disclosure": [
        200, 201, 203, 209, 212, 312, 319, 359, 497, 522, 532, 538, 668, 922,
    ],
    "Access control bypass": [
        264, 266, 269, 276, 284, 285, 287, 288, 290, 294, 295, 306, 307, 345, 346, 347, 425, 521, 613, 620, 639,
        640, 732, 798, 862, 863, 1390,
    ],
    "Denial of service": [
        369, 400, 401, 404, 405, 407, 476, 606, 617, 667, 674, 770, 772, 834, 835, 1333,
    ],
    "File access": [  # path traversal, symlinks, unsafe temporary files
        22, 23, 24, 35, 36, 59, 61, 73, 367, 377, 552,
    ],
}

LABELS = list(ATTACK_TYPES)
_BY_CWE = {f"CWE-{n}": label for label, cwes in ATTACK_TYPES.items() for n in cwes}
assert len(_BY_CWE) == sum(map(len, ATTACK_TYPES.values())), "a CWE is listed under two attack types"


def label_from_cwes(cwes):
    """First listed CWE that maps to an attack type, or None if none do."""
    return next((_BY_CWE[c] for c in cwes if c in _BY_CWE), None)


if __name__ == "__main__":
    assert label_from_cwes(["CWE-89"]) == "Injection"
    assert label_from_cwes(["NVD-CWE-noinfo", "CWE-20", "CWE-502"]) == "Code execution"  # skips unmapped ones
    assert label_from_cwes(["CWE-20"]) is None
    assert label_from_cwes([]) is None
    print("attack_types.py ok:", len(LABELS), "attack types,", len(_BY_CWE), "CWEs mapped")
