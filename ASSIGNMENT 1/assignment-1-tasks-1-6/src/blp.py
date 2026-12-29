"""Task 3: a small Bell-LaPadula reference monitor with compartments."""
from dataclasses import dataclass

LEVELS = {"Public": 0, "Restricted": 1, "Confidential": 2, "Secret": 3, "TopSecret": 4}


@dataclass(frozen=True)
class Label:
    level: str
    compartments: frozenset = frozenset()

    def dominates(self, other):
        return (LEVELS[self.level] >= LEVELS[other.level]
                and self.compartments >= other.compartments)

    def __str__(self):
        return f"({self.level}, {{{','.join(sorted(self.compartments))}}})"


def L(level, *comps):
    return Label(level, frozenset(comps))


SUBJECTS = {
    "Director": L("TopSecret", "CARD", "PSY", "LAB", "BILL"),
    "Cardiologist": L("Secret", "CARD", "LAB", "BILL"),
    "Psychiatrist": L("Secret", "PSY", "LAB"),
    "Nurse": L("Confidential", "CARD", "LAB"),
    "LabTech": L("Confidential", "LAB"),
    "Billing": L("Restricted", "BILL"),
    "Patient": L("Public"),
}

OBJECTS = {
    "PsychNote": L("Secret", "PSY"),
    "CardioDiagnosis": L("Secret", "CARD"),
    "AllergyRecord": L("Secret", "CARD"),
    "NursingNote": L("Confidential", "CARD"),
    "LabResult": L("Confidential", "LAB"),
    "DischargeSummary": L("Secret", "CARD", "LAB", "BILL"),
    "BillingFile": L("Restricted", "BILL"),
    "ClinicNotice": L("Public"),
}


def decide(subject, mode, obj):
    """Return (allowed, rule). mode is 'read' or 'append'."""
    s, o = SUBJECTS[subject], OBJECTS[obj]
    if mode == "read":
        ok = s.dominates(o)
        return ok, "simple security: subject " + ("dominates" if ok else "does not dominate") + " object"
    if mode == "append":
        ok = o.dominates(s)
        return ok, "*-property: object " + ("dominates" if ok else "does not dominate") + " subject"
    raise ValueError(f"unknown mode: {mode}")


def break_glass(subject, obj, reason, audit_log):
    """Emergency READ by a clinician. Always needs a reason and is logged."""
    if subject not in {"Nurse", "Cardiologist", "Psychiatrist"} or obj != "AllergyRecord":
        return False
    if not reason.strip():
        return False
    audit_log.append({"who": subject, "what": obj, "why": reason, "review": "pending"})
    return True


REQUESTS = [
    ("Director", "read", "PsychNote"),
    ("Cardiologist", "read", "CardioDiagnosis"),
    ("Nurse", "read", "CardioDiagnosis"),
    ("Billing", "read", "LabResult"),
    ("Cardiologist", "append", "BillingFile"),
    ("LabTech", "append", "LabResult"),
    ("LabTech", "read", "ClinicNotice"),
    ("Psychiatrist", "read", "CardioDiagnosis"),
    ("Billing", "append", "DischargeSummary"),
    ("Nurse", "read", "AllergyRecord"),
    ("Director", "append", "NursingNote"),
    ("Patient", "read", "CardioDiagnosis"),
]


def main():
    for i, (s, m, o) in enumerate(REQUESTS, 1):
        ok, why = decide(s, m, o)
        print(f"R{i:<3}{s:<13}{m:<7}{o:<18}{'ALLOW' if ok else 'DENY':<6}{why}")
    log = []
    ok = break_glass("Nurse", "AllergyRecord", "anaphylaxis, doctor unreachable", log)
    print("Break-glass:", "ALLOW (read only)" if ok else "DENY", "| audit:", log)


if __name__ == "__main__":
    main()
