"""Bell-LaPadula with compartments, trusted declassification and break-glass."""
LEVEL = {"Public": 0, "Restricted": 1, "Confidential": 2, "Secret": 3, "TopSecret": 4}
L = lambda lvl, *comp: (LEVEL[lvl], frozenset(comp))

def dominates(a, b):
    return a[0] >= b[0] and a[1] >= b[1]

SUBJECT = {
    "Director": L("TopSecret", "CARDIO", "ONCO", "PSY", "HIV", "LAB", "BILL"),
    "Cardiologist": L("Secret", "CARDIO", "LAB"),
    "Psychiatrist": L("Secret", "PSY"),
    "Nurse": L("Confidential", "CARDIO", "LAB"),
    "LabTech": L("Confidential", "LAB"),
    "Billing": L("Restricted", "BILL"),
    "Patient": L("Public"),
}
OBJECT = {
    "cardiac notes": L("Secret", "CARDIO"),
    "psychiatry notes": L("Secret", "PSY"),
    "HIV result": L("Secret", "HIV", "LAB"),
    "ward chart": L("Confidential", "CARDIO"),
    "lab values": L("Confidential", "LAB"),
    "invoice": L("Restricted", "BILL"),
    "health leaflet": L("Public"),
    "director audit": L("TopSecret", "CARDIO", "ONCO", "PSY", "HIV", "LAB", "BILL"),
}

def decide(who, op, obj, emergency=False, reason=""):
    s, o = SUBJECT[who], OBJECT[obj]
    if op == "read":
        if dominates(s, o):
            return "ALLOW", "subject dominates object"
        if emergency and reason and who in ("Cardiologist", "Nurse", "Psychiatrist"):
            return "ALLOW (break-glass)", "temporary, logged, reviewed within 24 h"
        return "DENY", "no read up (level or compartment)"
    if op == "write":
        if dominates(o, s):
            return "ALLOW", "object dominates subject"
        return "DENY", "no write down (*-property)"
    if op == "declassify":
        if who == "Director" and reason:
            return "ALLOW (trusted subject)", "logged, identifiers removed first"
        return "DENY", "only the Director may declassify, with a reason"
    raise ValueError(op)

REQUESTS = [
    ("Cardiologist", "read", "cardiac notes"), ("Cardiologist", "read", "psychiatry notes"),
    ("Nurse", "read", "ward chart"), ("Nurse", "read", "cardiac notes"),
    ("Nurse", "write", "cardiac notes"), ("Cardiologist", "write", "ward chart"),
    ("LabTech", "read", "lab values"), ("LabTech", "read", "HIV result"),
    ("Billing", "read", "invoice"), ("Billing", "read", "ward chart"),
    ("Patient", "read", "health leaflet"), ("Director", "read", "HIV result"),
    ("Director", "write", "invoice"),
    ("Director", "declassify", "cardiac notes", False, "anonymised research summary"),
    ("Cardiologist", "declassify", "cardiac notes", False, "send to insurer"),
    ("Nurse", "read", "cardiac notes", True, "cardiac arrest, doctor unreachable"),
    ("Billing", "read", "psychiatry notes", True, "insurance query"),
]
