"""Score a CSV of traffic records and write alerts.  python predict.py --input new.csv --output alerts.csv
`--print-tshark` prints the tshark command that extracts the exact fields the model needs from a pcap."""
import argparse, joblib, pandas as pd
import nids_core  # noqa: F401  (needed so joblib can unpickle the model classes)

ap = argparse.ArgumentParser()
ap.add_argument("--model", default="models/nids_model.joblib")
ap.add_argument("--input"); ap.add_argument("--output", default="alerts.csv")
ap.add_argument("--print-tshark", action="store_true")
a = ap.parse_args()
m = joblib.load(a.model)

if a.print_tshark:
    fields = " ".join(f"-e {c}" for c in m.prep.columns)
    print(f"tshark -r traffic.pcap -T fields -E header=y -E separator=, -E quote=d -E occurrence=f {fields} > features.csv")
    raise SystemExit
if not a.input:
    raise SystemExit("--input is required")
raw = pd.read_csv(a.input, low_memory=False)
res = m.detect(raw)
out = pd.concat([raw.reset_index(drop=True), res.reset_index(drop=True)], axis=1)
out.to_csv(a.output, index=False)
print(f"{len(res):,} records scored, {int(res.alert.sum()):,} alerts -> {a.output}")
print(res[res.alert].sort_values("risk", ascending=False).head(10).to_string())
