# AI-Based IIoT Network Intrusion Detection (working prototype)

A hybrid detector for industrial IoT traffic, trained on the **Edge-IIoTset** dataset:
- **Layer 1:** LightGBM classifier (known attacks: DDoS, scanning, MITM, injection, malware ...)
- **Layer 2:** IsolationForest trained on *Normal* traffic only (unknown / zero-day behaviour)
- **Fusion:** `risk = max(P(attack), 0.5 * anomaly/threshold)`; alert when `risk >= 0.5`
- **Explainable alerts:** top 3 features that pushed the decision are returned with every alert
- **Passive by design:** it only scores copies of traffic and never blocks anything

For the design rationale, full setup instructions, API usage, evaluation interpretation, and industrial deployment guidance, see [documetion/PROJECT_GUIDE.md](./documetion/PROJECT_GUIDE.md).
For dataset dimensions, attack classes, model choices, and evaluation metric definitions, see [documetion/MODEL_AND_DATASET_EXPLANATION.md](./documetion/MODEL_AND_DATASET_EXPLANATION.md).

## Files
| File | Purpose |
|---|---|
| `nids_core.py` | preprocessing + hybrid model |
| `train.py` | trains, evaluates, saves `models/nids_model.joblib`, `metrics.json`, and `confusion_matrix.csv` |
| `predict.py` | scores a CSV, writes `alerts.csv`; `--print-tshark` prints the pcap feature-extraction command |
| `serve.py` | REST API (`/health`, `/detect`) |
| `Dockerfile` | container for edge or server deployment |

## Step 1. Install (Python 3.10+)
```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Step 2. Put your dataset in place
Download Edge-IIoTset yourself (IEEE DataPort or Kaggle) and use the ML CSV from its
"Selected dataset for ML and DL" folder: **`ML-EdgeIIoT-dataset.csv`**. Place it here:
```
iiot-nids/data/ML-EdgeIIoT-dataset.csv
```
The code never downloads anything. It needs the columns `Attack_type` (and the feature columns).

## Step 3. Train and evaluate
```bash
python train.py --data data/ML-EdgeIIoT-dataset.csv
```
If your computer is slow or short on RAM, add `--max-rows 300000`.
Outputs: a printed report, `models/metrics.json`, `models/confusion_matrix.csv` and `models/nids_model.joblib`.
Read `metrics.json`: compare `classifier_only`, `anomaly_only` and `hybrid_fused`
(precision, recall, false_positive_rate, f1) and `detection_rate_per_attack_type`.

## Step 4. Zero-day test (your strongest viva/report evidence)
Hide one attack type from training, then see whether the system still flags it:
```bash
python train.py --data data/ML-EdgeIIoT-dataset.csv --holdout-attack DDoS_UDP --out models_holdout
```
Look at `zero_day_detection_rate` in `models_holdout/metrics.json`.
Repeat for other attack names (the script lists valid names if you mistype one).

## Step 5. Detect on new traffic
```bash
python predict.py --input some_records.csv --output alerts.csv
```
`alerts.csv` = your rows + `risk`, `p_attack`, `anomaly_score`, `predicted_type`, `alert`, `reasons`.
`Unknown_anomaly` means the classifier said Normal but the anomaly layer disagreed.

## Step 6. Run the API
```bash
export NIDS_API_KEY=change-me          # optional but recommended
uvicorn serve:app --host 0.0.0.0 --port 8000
```
Test:
```bash
curl http://localhost:8000/health
curl -X POST http://localhost:8000/detect -H "X-API-Key: change-me" \
  -H "Content-Type: application/json" \
  -d '{"records":[{"tcp.len":512,"tcp.flags":"0x0002","mbtcp.len":6}]}'
```
Missing columns are allowed (filled with training medians). Max 1000 records per call.

## Step 7. Deploy with Docker
```bash
python train.py --data data/ML-EdgeIIoT-dataset.csv      # creates models/nids_model.joblib
docker build -t iiot-nids .
docker run -d --name nids -p 8000:8000 -e NIDS_API_KEY=change-me \
  -v $(pwd)/models:/app/models:ro --restart unless-stopped iiot-nids
docker logs -f nids
```
The model is mounted from outside the image so you can update it without rebuilding.

## Step 8. Deploy at a plant (edge device)
1. Use an industrial PC or Raspberry Pi 4/5 (4 GB RAM or more) next to the plant switch.
2. Configure a **SPAN/mirror port** on the switch to a dedicated NIC of the sensor. Use receive-only
   (no IP on that NIC), so the sensor cannot affect production.
3. Capture packets (`tcpdump -i <nic> -w traffic.pcap`) and turn them into features with the command from
   `python predict.py --print-tshark` (it lists exactly the tshark fields this model uses; Edge-IIoTset
   features come from tshark field names). Run it, then score `features.csv` with `predict.py` or the API.
4. Send alerts to your SIEM (read `alerts.csv` or call the API from a small forwarder script).
5. **Roll out safely:** week 1 discovery only, weeks 2-4 learn the site's normal traffic, weeks 5-6 shadow
   mode (alerts reviewed by engineers, not forwarded), then production alerts.
6. Put the API behind HTTPS (nginx or Caddy) and keep it on a management VLAN only.

## Step 9. Keep it healthy
- Retrain with your plant's own labelled/benign traffic (`train.py` accepts any CSV in this format).
- Tune sensitivity with `--fpr` (default 0.005 = 0.5% of normal traffic flagged). Lower it for fewer alerts.
- Watch alert volume; a sudden jump may mean drift after a plant change, not an attack.

## Troubleshooting
- *Out of memory:* use `--max-rows`.
- *`Attack_type not found`:* you used the wrong CSV (use the ML CSV, not raw pcap files).
- *`libgomp` error on Linux:* `sudo apt install libgomp1`.

## Honest limitations (put these in your report)
- Edge-IIoTset is a lab testbed; scores near 99% are expected and will not carry over unchanged to a real plant.
  Validate on a second dataset and on your own traffic before claiming real-world accuracy.
- The random 80/20 split can leak similar rows between train and test. The zero-day test (Step 4) is the fairer check.
- The tshark step is provided as a starting point and should be tested against your own pcap files.
- This is a detection prototype: it alerts but does not block, and it is not a certified safety product.
