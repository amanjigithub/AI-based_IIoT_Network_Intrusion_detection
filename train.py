"""Train + evaluate the hybrid NIDS on the Edge-IIoTset ML CSV you downloaded.
Usage: python train.py --data data/ML-EdgeIIoT-dataset.csv [--holdout-attack DDoS_UDP]"""
import argparse, json, os
import numpy as np, pandas as pd, joblib
from lightgbm import LGBMClassifier
from sklearn.ensemble import IsolationForest
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from nids_core import load_csv, Prep, HybridNIDS, NORMAL

ap = argparse.ArgumentParser()
ap.add_argument("--data", required=True)
ap.add_argument("--out", default="models")
ap.add_argument("--holdout-attack", help="attack type kept out of training to test zero-day detection")
ap.add_argument("--fpr", type=float, default=0.005, help="target false-positive rate for the anomaly layer")
ap.add_argument("--max-rows", type=int, default=0, help="optional cap on rows (for slow machines)")
a = ap.parse_args()

df = load_csv(a.data)
if a.max_rows and len(df) > a.max_rows:
    df = df.sample(a.max_rows, random_state=42).reset_index(drop=True)
all_classes = sorted(df.Attack_type.unique())
print(f"Rows after de-duplication: {len(df):,}\n{df.Attack_type.value_counts().to_string()}\n")

if a.holdout_attack:
    if a.holdout_attack not in set(df.Attack_type):
        raise SystemExit(f"'{a.holdout_attack}' not in data. Choose from: {sorted(set(df.Attack_type))}")
    hold = df[df.Attack_type == a.holdout_attack]
    rest = df[df.Attack_type != a.holdout_attack]
    tr, te = train_test_split(rest, test_size=0.2, stratify=rest.Attack_type, random_state=42)
    te = pd.concat([te, hold])
else:
    tr, te = train_test_split(df, test_size=0.2, stratify=df.Attack_type, random_state=42)

prep = Prep().fit(tr)
Xtr, Xte = prep.transform(tr), prep.transform(te)
classes = sorted(tr.Attack_type.unique())
ytr = tr.Attack_type.map({c: i for i, c in enumerate(classes)})

clf = LGBMClassifier(n_estimators=300, learning_rate=0.1, num_leaves=63, class_weight="balanced",
                     n_jobs=-1, random_state=42, verbose=-1).fit(Xtr, ytr)

normal = Xtr[(tr.Attack_type == NORMAL).values]
fit_n, cal_n = train_test_split(normal, test_size=0.2, random_state=42)
iso = IsolationForest(n_estimators=200, max_samples=min(len(fit_n), 50000), n_jobs=-1,
                      random_state=42).fit(fit_n)
thr = float(np.quantile(-iso.score_samples(cal_n), 1 - a.fpr))

model = HybridNIDS(prep, clf, classes, iso, thr)
_, proba, p_attack, anom, risk, pred = model.score(te)
y_true = (te.Attack_type != NORMAL).values

def bin_stats(alert):
    tp, fp = (alert & y_true).sum(), (alert & ~y_true).sum()
    fn, tn = (~alert & y_true).sum(), (~alert & ~y_true).sum()
    return {"precision": round(tp / max(tp + fp, 1), 4), "recall": round(tp / max(tp + fn, 1), 4),
            "false_positive_rate": round(fp / max(fp + tn, 1), 4), "f1": round(2 * tp / max(2 * tp + fp + fn, 1), 4)}

metrics = {
    "classifier_only": bin_stats(p_attack >= 0.5),
    "anomaly_only": bin_stats(anom >= thr),
    "hybrid_fused": bin_stats(risk >= 0.5),
}
alert = risk >= 0.5
per_type = pd.DataFrame({"type": te.Attack_type.values, "alert": alert}).groupby("type").alert.mean().round(4)
metrics["detection_rate_per_attack_type"] = per_type.to_dict()
known = te.Attack_type.isin(classes)
metrics["multiclass_macro_f1_on_known_types"] = round(float(f1_score(
    te.Attack_type[known], pred[known.values], average="macro")), 4)
cm = confusion_matrix(te.Attack_type, pred, labels=all_classes)
metrics["multiclass_confusion_matrix"] = {"labels": all_classes, "matrix": cm.tolist()}
if a.holdout_attack:
    metrics["zero_day_detection_rate"] = float(per_type[a.holdout_attack])
    metrics["zero_day_attack"] = a.holdout_attack

print(json.dumps(metrics, indent=2))
print("\nPer-class report (known types):\n", classification_report(te.Attack_type[known], pred[known.values], digits=4, zero_division=0))
os.makedirs(a.out, exist_ok=True)
joblib.dump(model, os.path.join(a.out, "nids_model.joblib"))
cm_df = pd.DataFrame(cm, index=all_classes, columns=all_classes)
cm_df.index.name = "actual"
cm_df.columns.name = "predicted"
cm_df.to_csv(os.path.join(a.out, "confusion_matrix.csv"))
json.dump(metrics, open(os.path.join(a.out, "metrics.json"), "w"), indent=2)
print(f"Saved model + metrics to {a.out}/")
