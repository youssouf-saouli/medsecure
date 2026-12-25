"""Privacy-preserving readmission-risk model (30-day readmission).

Pipeline:
  1. Load the fictitious dataset (data/patients_ml.csv).
  2. Data minimisation / pseudonymisation: direct identifiers (names, birth date,
     zip code, patient_id) are dropped BEFORE training; birth date becomes an age.
     Sex is left out too, see SEX_COMPARISON.
  3. Train a small logistic regression (pure Python, no heavy dependency so it
     runs on free serverless hosting).
  4. Input validation on predictions (bounded numeric ranges) to resist abuse.
"""
import csv
import math
import os
from datetime import date

DATA_PATH = os.path.join(os.path.dirname(__file__), "data", "patients_ml.csv")
FEATURES = ["age", "nb_visits_12m", "comorbidity_score"]
BOUNDS = {"age": (0, 120), "nb_visits_12m": (0, 100), "comorbidity_score": (0, 10)}
DIRECT_IDENTIFIERS = ["patient_id", "first_name", "last_name", "birth_date", "zip_code"]

# Why sex is not an input. In the 20 INVENTED rows, 9 of 10 men and 0 of 10 women are readmitted, so a
# model given the sex learns that accident of the table. "unseen" = each row predicted by a model
# trained on the 19 others. Recomputed by tests/test_app.py; says nothing about real patients.
SEX_COMPARISON = {
    "with_sex": {"unseen_correct": 18, "brier": 0.066, "woman": 0.32, "man": 0.90},
    "without_sex": {"unseen_correct": 17, "brier": 0.078, "woman": 0.95, "man": 0.95},
}


def _age(birth, ref):
    b = date.fromisoformat(birth)
    r = date.fromisoformat(ref)
    return r.year - b.year - ((r.month, r.day) < (b.month, b.day))


def load_pseudonymised(path=DATA_PATH):
    rows = []
    with open(path, encoding="utf-8") as f:
        for r in csv.DictReader(f):
            rows.append({
                "age": _age(r["birth_date"], r["admission_date"]),
                "nb_visits_12m": int(r["nb_visits_12m"]),
                "comorbidity_score": int(r["comorbidity_score"]),
                "is_male": 1 if r["gender"] == "M" else 0,
                "label": int(r["readmitted_30d"]),
            })
    return rows


class ReadmissionModel:
    def __init__(self, features=FEATURES):
        self.features = features
        self.mean, self.std, self.w, self.b = {}, {}, [0.0] * len(features), 0.0
        self.accuracy = None
        self.n = 0

    def _x(self, row):
        return [(row[f] - self.mean[f]) / self.std[f] for f in self.features]

    def fit(self, rows, epochs=3000, lr=0.1, l2=0.01):
        self.n = len(rows)
        for f in self.features:
            vals = [r[f] for r in rows]
            m = sum(vals) / len(vals)
            s = math.sqrt(sum((v - m) ** 2 for v in vals) / len(vals)) or 1.0
            self.mean[f], self.std[f] = m, s
        X = [self._x(r) for r in rows]
        y = [r["label"] for r in rows]
        for _ in range(epochs):
            gw = [0.0] * len(self.features)
            gb = 0.0
            for xi, yi in zip(X, y):
                err = self._sigmoid(sum(w * v for w, v in zip(self.w, xi)) + self.b) - yi
                gw = [g + err * v for g, v in zip(gw, xi)]
                gb += err
            n = len(X)
            self.w = [w - lr * (g / n + l2 * w) for w, g in zip(self.w, gw)]
            self.b -= lr * gb / n
        correct = sum((self.predict_proba_row(r) >= 0.5) == bool(r["label"]) for r in rows)
        self.accuracy = correct / len(rows)
        return self

    @staticmethod
    def _sigmoid(z):
        return 1 / (1 + math.exp(-max(min(z, 50), -50)))

    def predict_proba_row(self, row):
        return self._sigmoid(sum(w * v for w, v in zip(self.w, self._x(row))) + self.b)

    def predict(self, age, nb_visits_12m, comorbidity_score):
        row = {"age": age, "nb_visits_12m": nb_visits_12m, "comorbidity_score": comorbidity_score}
        for k, (lo, hi) in BOUNDS.items():
            if not (lo <= row[k] <= hi):
                raise ValueError(f"{k} must be between {lo} and {hi}")
        return self.predict_proba_row(row)


_model = None


def get_model():
    global _model
    if _model is None:
        _model = ReadmissionModel().fit(load_pseudonymised())
    return _model
