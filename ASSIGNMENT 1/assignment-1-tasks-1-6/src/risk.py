"""Task 1: rank attacks by likelihood x impact (1-5 scales)."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Attack:
    name: str
    kind: str          # Passive or Active
    likelihood: int
    safety: int        # patient-safety impact
    privacy: int
    operations: int
    stealth: int       # how hard it is to notice (tie-break only)

    @property
    def impact(self):
        return max(self.safety, self.privacy, self.operations)

    @property
    def score(self):
        return self.likelihood * self.impact


ATTACKS = [
    Attack("Modification of prescriptions", "Active", 4, 5, 2, 3, 5),
    Attack("Eavesdropping", "Passive", 5, 1, 4, 1, 5),
    Attack("Masquerade as a doctor", "Active", 3, 5, 4, 3, 4),
    Attack("Replay of old orders", "Active", 3, 4, 1, 2, 4),
    Attack("Denial of service", "Active", 3, 4, 1, 4, 1),
    Attack("Traffic analysis", "Passive", 3, 1, 2, 1, 5),
]


def ranked(attacks=ATTACKS):
    """Highest score first; ties go to patient safety, then stealth."""
    return sorted(attacks, key=lambda a: (a.score, a.safety, a.stealth), reverse=True)


def main():
    print(f"{'#':<3}{'Attack':<32}{'Type':<9}L  I  Score")
    for i, a in enumerate(ranked(), 1):
        print(f"{i:<3}{a.name:<32}{a.kind:<9}{a.likelihood}  {a.impact}  {a.score}")


if __name__ == "__main__":
    main()
