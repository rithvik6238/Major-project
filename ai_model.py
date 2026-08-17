"""Legacy helper kept for the original standalone ``detector.py``.

The shared ``attack_model.pkl`` is now a bundle (classifier + anomaly detector)
trained on non-circular features (see ``train_model.py``). This shim exposes the
classifier with the current 4-feature signature so the legacy script keeps
working against the same model file the app uses.
"""
import joblib

_bundle = joblib.load("attack_model.pkl")
_clf = _bundle["classifier"] if isinstance(_bundle, dict) else _bundle


def predict_attack(failed_attempts, unique_users, attempts_per_user, targets_privileged):
    feats = [[failed_attempts, unique_users, attempts_per_user, targets_privileged]]
    prediction = _clf.predict(feats)
    probability = _clf.predict_proba(feats)
    return int(prediction[0]), round(max(probability[0]) * 100, 2)
