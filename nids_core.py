"""Core of the AI-based IIoT NIDS: preprocessing + hybrid detector (LightGBM + IsolationForest)."""
import re
import numpy as np
import pandas as pd

NORMAL = "Normal"
LABEL_COLS = ["Attack_label", "Attack_type"]
# Identifier / raw-payload columns of Edge-IIoTset that cause shortcut learning or are not usable features.
DROP_COLS = [
    "frame.time", "ip.src_host", "ip.dst_host", "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
    "http.file_data", "http.request.full_uri", "icmp.transmit_timestamp", "http.request.uri.query",
    "tcp.options", "tcp.payload", "tcp.srcport", "tcp.dstport", "udp.port", "mqtt.msg",
]
MAX_CARDINALITY = 200  # text columns with more distinct values than this are dropped


def load_csv(path):
    df = pd.read_csv(path, low_memory=False)
    df = df.drop_duplicates().reset_index(drop=True)  # removes duplicates -> less leakage
    if "Attack_type" not in df.columns:
        raise ValueError("Column 'Attack_type' not found. Use the Edge-IIoTset ML CSV (e.g. ML-EdgeIIoT-dataset.csv).")
    df["Attack_type"] = df["Attack_type"].astype(str).str.strip()
    return df


def _to_num(s):
    out = pd.to_numeric(s, errors="coerce")
    miss = out.isna() & s.notna()
    if miss.any():  # hex strings such as 0x00000010
        hx = s[miss].astype(str).map(lambda v: int(v, 16) if re.fullmatch(r"0x[0-9a-fA-F]+", v) else np.nan)
        out.loc[miss] = hx
    return out


class Prep:
    """Turns raw Edge-IIoTset-style rows into a numeric matrix. Unknown / missing values are handled."""

    def fit(self, X):
        X = X.drop(columns=[c for c in DROP_COLS + LABEL_COLS if c in X.columns])
        self.num, self.cat, self.median = [], {}, {}
        for c in X.columns:
            s = X[c]
            n = _to_num(s)
            if s.notna().sum() == 0:
                continue
            if n.notna().sum() >= 0.9 * s.notna().sum():
                self.num.append(c)
                self.median[c] = float(n.median()) if n.notna().any() else 0.0
            elif s.nunique() <= MAX_CARDINALITY:
                self.cat[c] = {v: i for i, v in enumerate(sorted(s.dropna().astype(str).unique()))}
        self.columns = self.num + list(self.cat)
        return self

    def transform(self, X):
        out = {}
        for c in self.num:
            s = X[c] if c in X.columns else pd.Series(np.nan, index=X.index)
            out[c] = _to_num(s).fillna(self.median[c]).astype("float32")
        for c, m in self.cat.items():
            s = X[c].astype(str) if c in X.columns else pd.Series("", index=X.index)
            out[c] = s.map(m).fillna(-1).astype("float32")
        return pd.DataFrame(out, index=X.index)[self.columns]


class HybridNIDS:
    """Layer 1: LightGBM multi-class classifier (known attacks).
    Layer 2: IsolationForest trained on Normal traffic only (unknown attacks).
    Fusion : risk = max(P(attack), 0.5 * anomaly/threshold); alert if risk >= 0.5."""

    def __init__(self, prep, clf, classes, iso, anom_thr):
        self.prep, self.clf, self.classes, self.iso, self.anom_thr = prep, clf, list(classes), iso, anom_thr
        self.normal_idx = self.classes.index(NORMAL)

    def score(self, raw):
        X = self.prep.transform(raw)
        proba = self.clf.predict_proba(X)
        p_attack = 1.0 - proba[:, self.normal_idx]
        anom = -self.iso.score_samples(X)
        risk = np.clip(np.maximum(p_attack, 0.5 * anom / self.anom_thr), 0, 1)
        pred = np.array(self.classes)[proba.argmax(1)]
        return X, proba, p_attack, anom, risk, pred

    def detect(self, raw, explain=True, max_explain=50):
        X, proba, p_attack, anom, risk, pred = self.score(raw)
        alert = risk >= 0.5
        res = pd.DataFrame({"risk": risk.round(4), "p_attack": p_attack.round(4),
                            "anomaly_score": anom.round(4), "predicted_type": pred, "alert": alert},
                           index=raw.index)
        # unusual traffic the classifier calls "Normal" is reported as a possible unknown attack
        res.loc[alert & (res.predicted_type == NORMAL), "predicted_type"] = "Unknown_anomaly"
        res["reasons"] = ""
        if explain and alert.any():
            F = X.shape[1]
            idx = np.where(alert)[0][:max_explain]
            contrib = self.clf.predict(X.iloc[idx], pred_contrib=True)
            for r, i in enumerate(idx):
                k = int(proba[i].argmax()) if pred[i] != NORMAL else int(np.argsort(proba[i])[-2])
                c = contrib[r, k * (F + 1):(k + 1) * (F + 1) - 1]
                top = np.argsort(-c)[:3]
                res.iloc[i, res.columns.get_loc("reasons")] = "; ".join(
                    f"{X.columns[j]}={X.iloc[i, j]:g}" for j in top)
        return res
