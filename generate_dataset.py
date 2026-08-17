"""Generate a realistic, *non-circular* brute-force training dataset.

Each row describes one source IP observed over a log window, using features that
are genuinely INDEPENDENT signals an auth log actually exposes:

    failed_attempts     total failed logins from the IP
    unique_users        number of distinct usernames tried
    attempts_per_user   failed_attempts / unique_users  (how focused the attack is)
    targets_privileged  1 if a privileged account (root/admin/...) was targeted

Why this is better than the original generator:
  * the old `login_rate` column was a *literal copy* of `failed_attempts`
    (a degenerate, redundant feature) — removed.
  * the old label was a hard threshold rule (`attempts >= 6 and time_gap <= 10`),
    so the "model" only memorised an if-statement. Here the benign and attacker
    populations deliberately OVERLAP and a few labels are flipped as noise, so a
    classifier must learn real probabilistic structure and cannot hit 100%.
"""
import random

import pandas as pd

random.seed(42)

N_PER_CLASS = 3000
PRIV_PROB_BENIGN = 0.08          # a real admin occasionally logs in as root
PRIV_PROB_ATTACK = 0.70          # attackers love privileged accounts
LABEL_NOISE = 0.04               # fraction of labels flipped -> fuzzy boundary

FEATURES = ["failed_attempts", "unique_users", "attempts_per_user", "targets_privileged"]


def _clip(v: float, lo: int, hi: int) -> int:
    return max(lo, min(hi, int(round(v))))


def benign_sample() -> tuple[int, int, int]:
    """A legitimate user fat-fingering their password."""
    attempts = _clip(random.gauss(2.4, 1.4), 1, 9)   # mostly 1-4, rare tail to ~9
    unique = 1 if random.random() < 0.88 else 2       # almost always one account
    unique = min(unique, attempts)
    privileged = 1 if random.random() < PRIV_PROB_BENIGN else 0
    return attempts, unique, privileged


def attacker_sample() -> tuple[int, int, int]:
    """A brute-force / credential-stuffing source."""
    if random.random() < 0.55:
        # focused brute force / password spray on a handful of accounts
        attempts = _clip(random.gauss(35, 22), 4, 200)
        unique = random.randint(1, 3)
    else:
        # credential stuffing across many usernames
        attempts = _clip(random.gauss(55, 35), 6, 300)
        unique = random.randint(4, 50)
    unique = min(unique, attempts)
    privileged = 1 if random.random() < PRIV_PROB_ATTACK else 0
    return attempts, unique, privileged


def main() -> None:
    rows = []
    for _ in range(N_PER_CLASS):
        for label, sampler in ((0, benign_sample), (1, attacker_sample)):
            attempts, unique, privileged = sampler()
            attempts_per_user = round(attempts / unique, 3)
            y = label
            if random.random() < LABEL_NOISE:
                y = 1 - y                                  # inject label noise
            rows.append([attempts, unique, attempts_per_user, privileged, y])

    df = pd.DataFrame(rows, columns=[*FEATURES, "label"])
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)  # shuffle
    df.to_csv("attack_data_large.csv", index=False)

    print(f"Dataset created: {len(df)} rows, {df.label.mean() * 100:.1f}% positive")
    print(df.head(8).to_string(index=False))


if __name__ == "__main__":
    main()
