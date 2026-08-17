"""Self-test: prove per-user data persists to Firestore.

The Academy state document (`users/{uid}/academy/state`) holds the WHOLE per-user
blob — Academy progress AND all Arcade game state (flags, scores, cards, story,
pet, identity, active theme) which the frontend nests under `state.arcade`.
This writes a sample blob under a throwaway uid, reads it back, checks equality,
then deletes it. Run:  python scripts/verify_firestore.py
"""
from __future__ import annotations

from app import auth, store

UID = "talos_selftest_tmp"
SAMPLE = {
    "xp": 1234,
    "badges": ["first", "ctf3"],
    "streak": 5,
    "arcade": {
        "flags": ["src", "konami", "header"],
        "scores": {"td": 9, "escape": 73},
        "cards": {"owned": ["sqli", "log4shell"], "wins": 2},
        "story": {"done": ["recruit", "recon"]},
        "pet": {"name": "Bitsy", "integ": 80, "happy": 60, "energy": 70},
        "identity": {"handle": "GhostByte42", "rankNm": "Operative"},
        "themes": ["default", "matrix", "amber"],
        "activeTheme": "matrix",
    },
}


def main() -> None:
    print(f"[write] users/{UID}/academy/state  (academy + nested arcade blob)")
    store.save_academy(UID, SAMPLE)

    got = store.get_academy(UID)
    equal = got == SAMPLE
    print("[read]  arcade.flags     :", got.get("arcade", {}).get("flags"))
    print("[read]  arcade.pet       :", got.get("arcade", {}).get("pet"))
    print("[read]  activeTheme      :", got.get("arcade", {}).get("activeTheme"))
    print("round-trip equal         :", equal)

    # cleanup -- remove the throwaway doc
    (auth.db().collection("users").document(UID)
     .collection("academy").document("state").delete())
    after = store.get_academy(UID)
    cleaned = not after
    print("after cleanup (empty)    :", after)

    print("\nRESULT:", "PASS - per-user Firestore round-trip works"
          if equal and cleaned else "FAIL")


if __name__ == "__main__":
    main()
