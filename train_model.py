"""Train the brute-force detector.

Two complementary models, saved together as a bundle in ``attack_model.pkl``:

  * classifier  - a RandomForest that predicts attack / not-attack from the
                  non-circular features in ``generate_dataset.py``.
  * anomaly     - an IsolationForest fitted on *benign* traffic only, so it can
                  flag IPs whose behaviour is an outlier even when the supervised
                  model is unsure (unsupervised anomaly detection).

Hardened vs. the original:
  * trains on a numpy array (no feature-name mismatch warnings at predict time)
  * regularised tree depth + leaf size so the forest can't memorise label noise
  * reports held-out metrics AND 5-fold cross-val F1, so a realistic (<100%)
    score is visible — proof the model learns signal rather than a rule.
"""
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import cross_val_score, train_test_split

DATASET = "attack_data_large.csv"
FEATURES = ["failed_attempts", "unique_users", "attempts_per_user", "targets_privileged"]
MODEL_PATH = "attack_model.pkl"


def main() -> None:
    data = pd.read_csv(DATASET)
    X = data[FEATURES].values        # numpy -> no feature-name warnings at predict
    y = data["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=8,             # cap depth so noise isn't memorised
        min_samples_leaf=5,
        class_weight="balanced",
        random_state=42,
    )
    clf.fit(X_train, y_train)

    print("Held-out test performance:")
    print(classification_report(y_test, clf.predict(X_test), digits=3))

    cv = cross_val_score(clf, X, y, cv=5, scoring="f1")
    print(f"5-fold CV F1: {cv.mean():.3f} +/- {cv.std():.3f}")
    print("Feature importances:",
          {f: round(i, 3) for f, i in zip(FEATURES, clf.feature_importances_)})

    # Anomaly detector: learn the shape of NORMAL (benign) traffic only.
    benign = X[y == 0]
    iso = IsolationForest(n_estimators=200, contamination=0.05, random_state=42)
    iso.fit(benign)

    joblib.dump(
        {"classifier": clf, "anomaly": iso, "features": FEATURES, "version": 2},
        MODEL_PATH,
    )
    print(f"Saved bundle (classifier + anomaly) -> {MODEL_PATH}")


if __name__ == "__main__":
    main()
