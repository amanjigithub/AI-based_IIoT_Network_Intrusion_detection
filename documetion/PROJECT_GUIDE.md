# IIoT Network Intrusion Detection System — Project Guide

This guide explains the prototype's purpose, design, training workflow, installation, API, deployment options, and safe use in an industrial environment. It is intended for a project reviewer or mentor as well as someone setting up the code.

## 1. Project summary

This project is a passive, machine-learning-based network intrusion detection prototype for Industrial Internet of Things (IIoT) traffic. It uses the Edge-IIoTset machine-learning CSV to learn known attack classes and a model of normal traffic.

The detector combines:

1. A **LightGBM multiclass classifier** that estimates whether a record resembles one of the attack types seen during training.
2. An **Isolation Forest** fitted only on normal training records to measure how unusual a record looks.
3. A **risk-fusion rule** that turns both scores into an alert decision.

The project can score a CSV in batch or accept feature records through a FastAPI service. It does **not** capture packets by itself, prevent attacks, or replace a production security monitoring system. Its intended role is to score traffic that has already been converted into the features used by the model.

## 2. What was built, how, and why

### What was built

- `nids_core.py`: loads and preprocesses data, defines the hybrid model, scores records, and creates alert explanations.
- `train.py`: trains both models, evaluates them, and saves the trained model and metrics.
- `predict.py`: scores a CSV and writes the results to another CSV. It can also print a starting `tshark` extraction command.
- `serve.py`: exposes model health and detection through a REST API.
- `Dockerfile`: packages the API runtime. The trained model is mounted separately rather than copied into the image.
- `README.md`: quick-start instructions.

### Why use two models?

A supervised classifier is useful for recognizing attack patterns represented in labelled training data. It may be less reliable when traffic differs from those examples. The anomaly model provides a second signal: it learns the shape of normal training traffic and scores deviations from it.

Combining the two signals is intended to improve coverage, not to guarantee zero-day detection. The anomaly model can also flag benign but unusual changes, and the classifier can make mistakes. Evaluation and site-specific tuning are therefore essential.

### Why remove some features?

The preprocessor drops selected identifiers and raw-payload fields, including IP addresses, ports, timestamps, payloads, and some full URI fields. These can cause the model to memorize dataset-specific details or include information unsuitable for generalizing to another network. The exact list is in `DROP_COLS` in `nids_core.py`.

The preprocessor also:

- Converts numeric strings to numbers, including hexadecimal strings such as `0x0002`.
- Fills missing numeric values with medians learned from the training split.
- Encodes lower-cardinality text values as numeric category IDs.
- Drops text columns with more than 200 distinct values and columns that are entirely empty.
- Assigns unseen categorical values the value `-1`.

Preprocessing is fitted on training data and then reused for test and prediction data. This prevents test rows from determining training medians or category mappings.

## 3. How training and detection work

### Training workflow

1. `train.py` reads the CSV and requires an `Attack_type` column.
2. `nids_core.py` removes exact duplicate rows and normalizes label whitespace.
3. Unless a holdout attack is requested, the script makes a stratified 80/20 train/test split using a fixed random seed.
4. `Prep` learns which features to keep, numeric medians, and categorical mappings from the training split.
5. LightGBM is trained as a multiclass classifier over the attack types present in the training data.
6. Isolation Forest is fitted using only the normal training rows. A separate portion of normal rows is used to set its anomaly threshold according to `--fpr` (default `0.005`, or 0.5%).
7. The script compares the classifier-only, anomaly-only, and fused alert results on the test split and saves:
   - `models/nids_model.joblib`
   - `models/metrics.json`
   - `models/confusion_matrix.csv` (15-class LightGBM confusion matrix)

`--max-rows` can cap the number of input rows for a resource-limited experiment. Because it samples rows, results from a capped dataset are not directly comparable with the full-data run.

### Scoring and alert rule

For each record, the classifier's attack probability is calculated as:

```text
P(attack) = 1 - P(Normal)
```

The Isolation Forest produces an anomaly score. The two signals are fused as:

```text
risk = clip(max(P(attack), 0.5 * anomaly_score / anomaly_threshold), 0, 1)
alert = risk >= 0.5
```

If a record triggers an alert while the classifier's most likely class is `Normal`, the result is named `Unknown_anomaly`. Otherwise, the predicted attack class is returned.

For up to 50 alerted records per batch, the code also calculates feature contributions from LightGBM and reports up to three top feature names and values. These are model-based hints, not proof that those features caused an attack.

The `--fpr` option controls the calibration of the **anomaly layer**. It does not directly set the overall hybrid false-positive rate, because the fused score also includes the classifier's attack probability.

## 4. Results and what they mean

For the training run already performed in this workspace, the test set contained 31,398 rows after deduplication. The saved `models/metrics.json` reports:

| Evaluation mode | Precision | Attack recall / TPR | False-positive rate | F1 |
|---|---:|---:|---:|---:|
| Classifier only | 97.09% | 99.66% | 16.34% | 98.36% |
| Anomaly only | 99.29% | 11.57% | 0.45% | 20.73% |
| Hybrid fused | 97.01% | 99.66% | 16.75% | 98.32% |

The known-class multiclass macro F1 for that run was 83.33%. The printed classification report also showed 86.26% multiclass accuracy.

Interpretation:

- **Recall / true-positive rate** is the fraction of attack records in the test set that were flagged.
- **False-positive rate** is the fraction of normal test records incorrectly flagged.
- **Precision** is the fraction of flagged records that were attacks in this test set.
- The hybrid's 16.75% false-positive rate is high. A busy plant could receive too many false alarms without further validation and tuning.
- The anomaly-only model's low false-positive rate came with low attack recall. This illustrates the trade-off rather than proving that either layer is sufficient by itself.

These are results on a lab dataset and one random split, not a prediction of performance on a real plant. Similar records can occur in both sides of a random split. The holdout-attack option is a stronger experiment for checking whether anomalies from an attack type excluded from classifier training are still flagged, but it still does not replace testing on independent, site-specific traffic.

Always consult the current `models/metrics.json` after training; metrics can change with data, preprocessing, dependencies, and training options.

## 5. Installation and first run

### Requirements

- Python 3.10 or later.
- The dataset CSV, downloaded separately.
- For Docker deployment, Docker Desktop or Docker Engine.
- On macOS, LightGBM may need OpenMP: `brew install libomp`.
- On Debian/Ubuntu Linux outside Docker, a missing `libgomp` library can be installed with `sudo apt install libgomp1`.

### Get the source

The source is available on the project's GitHub branch:

```bash
git clone --branch feature/iiot-nids \
  https://github.com/amanjigithub/AI-based_IIoT_Network_Intrusion_detection.git
cd AI-based_IIoT_Network_Intrusion_detection
```

### Create an environment and install dependencies

macOS/Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Windows PowerShell:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Download and place the dataset

The project does not download the data automatically. Get the Edge-IIoTset dataset from the [Kaggle dataset page](https://www.kaggle.com/datasets/mohamedamineferrag/edgeiiotset-cyber-security-dataset-of-iot-iiot), following its current terms. Use `ML-EdgeIIoT-dataset.csv` from the “Selected dataset for ML and DL” folder and place it at:

```text
data/ML-EdgeIIoT-dataset.csv
```

The ML CSV is needed for training, but it is not needed by the running API after a model has been produced. The source branch does not contain the dataset or trained model.

### Train and inspect the report

```bash
python train.py --data data/ML-EdgeIIoT-dataset.csv
```

For a smaller experiment:

```bash
python train.py --data data/ML-EdgeIIoT-dataset.csv --max-rows 300000
```

To keep one attack type out of classifier training and measure how often the system flags it:

```bash
python train.py --data data/ML-EdgeIIoT-dataset.csv \
  --holdout-attack DDoS_UDP --out models_holdout
```

The script prints the class report and binary alert metrics. Inspect `models/metrics.json` (or `models_holdout/metrics.json`) for the saved metrics and matrix data. The 15-class matrix is also written to `models/confusion_matrix.csv` (or the matching `--out` directory). Choose a valid attack name exactly as it appears in the dataset.

## 6. Use the model

### Score a CSV

The input CSV should contain feature columns compatible with training. The `Attack_type` label is not required for prediction.

```bash
python predict.py --input some_records.csv --output alerts.csv
```

The output contains the original rows plus:

- `risk`: fused risk score.
- `p_attack`: classifier's estimated probability of any known attack.
- `anomaly_score`: Isolation Forest score.
- `predicted_type`: predicted known type or `Unknown_anomaly`.
- `alert`: true when risk is at least 0.5.
- `reasons`: top feature hints for an alert, when calculated.

To print the project's starting point for feature extraction from a PCAP:

```bash
python predict.py --print-tshark
```

This prints a `tshark` command based on the model's selected feature names. Validate the output against the installed `tshark` version and your own capture format; the project does not run packet capture or continuously convert packets into features.

### Run the REST API

Start the API locally after training:

```bash
uvicorn serve:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/docs` for interactive API documentation, or `http://127.0.0.1:8000/health` for model status. The API has:

- `GET /health`: reports status, trained class names, and feature count.
- `POST /detect`: accepts JSON with a `records` list containing 1 to 1,000 feature records.

Example request:

```bash
curl -X POST http://127.0.0.1:8000/detect \
  -H 'Content-Type: application/json' \
  -d '{"records":[{"tcp.len":512,"tcp.flags":"0x0002","mbtcp.len":6}]}'
```

If an API key is configured, send it in the `X-API-Key` header:

```bash
export NIDS_API_KEY='replace-with-a-long-random-secret'
uvicorn serve:app --host 127.0.0.1 --port 8000
```

Then add `-H 'X-API-Key: replace-with-a-long-random-secret'` to the request. The key is optional in the current implementation; if `NIDS_API_KEY` is unset, `/detect` is unauthenticated. Do not expose an unauthenticated instance to the public internet.

The API loads the model when `serve.py` starts. The file defaults to `models/nids_model.joblib`; set `NIDS_MODEL` if it is stored elsewhere. A missing or incompatible model prevents startup.

## 7. Docker deployment

Train the model first, then build the image from the project directory:

```bash
docker build -t iiot-nids .
```

Run the API with the model mounted read-only:

```bash
docker run -d --name nids \
  -p 8000:8000 \
  -e NIDS_API_KEY='replace-with-a-long-random-secret' \
  -v "$(pwd)/models:/app/models:ro" \
  --restart unless-stopped \
  iiot-nids
```

Check it with `curl http://localhost:8000/health`. View logs with `docker logs -f nids`. The Docker image installs the runtime dependencies and `libgomp1`, but the model is intentionally supplied separately. Keep the model directory available on the host and back it up.

For a hosted demo, the host must be able to access the model at startup. The source branch does not include it. Supply the artifact using the host's supported storage mechanism or a controlled model artifact repository; avoid committing large data/model files or secrets to a public source repository.

## 8. How this could fit into an industry workflow

The intended pattern is **passive detection and human review**, for example:

```text
Switch mirror/SPAN port
        ↓
Receive-only sensor and packet/flow feature extraction
        ↓
Feature records sent over a restricted management network
        ↓
NIDS API or local batch scoring
        ↓
Alert review by an operator / SOC
        ↓
Optional forwarding to a SIEM
```

The current code implements the model, CSV scoring, and a REST API. It does **not** implement the sensor, continuous PCAP processing, a SIEM connector, an operator dashboard, or automated response. Those are separate integrations that need engineering and testing.

Before any operational use:

1. Keep the sensor passive. Use a switch mirror port and a receive-only capture interface; do not place a blocking component in the control path.
2. Test feature extraction against the site's actual protocols and traffic. Dataset column names alone do not guarantee that live features have the same meaning or units.
3. Run in discovery and shadow mode first. Have engineers review alerts and compare them with trusted labels.
4. Measure false-positive rate, missed attacks, alert volume, and performance by device, protocol, and attack type on independent site data.
5. Restrict API access to a management VLAN or private network. Use TLS at the network boundary, strong authentication, firewall rules, secret storage, logging, and a retention policy.
6. Treat alerts as investigation leads, not proof of compromise. Do not use this prototype to block traffic or make safety-critical decisions.
7. Monitor for drift after equipment, firmware, network, or process changes. Retrain only with reviewed and appropriately labelled data, then evaluate the new model before promotion.

For a mentor/demo presentation, show `/docs`, run one example request, explain the two detector layers and risk rule, and present both the high recall and the 16.75% hybrid false-positive rate. Be explicit that the false-positive rate makes the current model unsuitable for unattended production alerting without further validation and tuning.

## 9. Files and outputs

| Path | Role |
|---|---|
| `nids_core.py` | Data loading, preprocessing, scoring, fusion, and explanation |
| `train.py` | Training, evaluation, and model/metric output |
| `predict.py` | Batch CSV scoring and `tshark` command generation |
| `serve.py` | FastAPI health and detection routes |
| `requirements.txt` | Python dependencies |
| `Dockerfile` | Container runtime definition |
| `data/ML-EdgeIIoT-dataset.csv` | Dataset supplied by the user; not included in source control |
| `models/nids_model.joblib` | Trained detector loaded by the API; generated by training |
| `models/metrics.json` | Evaluation metrics from the corresponding training run |
| `models/confusion_matrix.csv` | Actual-by-predicted LightGBM counts for all dataset classes |

## 10. Troubleshooting

- **`Attack_type` missing:** use the Edge-IIoTset ML CSV, not a raw PCAP or a different dataset format.
- **Model file missing:** train first or set `NIDS_MODEL` to the correct model path.
- **LightGBM reports `libomp.dylib` on macOS:** install OpenMP with `brew install libomp`, then retry.
- **`libgomp` missing on Debian/Ubuntu:** install `libgomp1`; the provided Dockerfile already installs it.
- **Out of memory during training:** use `--max-rows` for an experiment, reduce workload, or train on a machine with more memory. Record the row cap because it changes the experiment.
- **Many false alarms:** review the current test metrics and validate on representative normal traffic. The `--fpr` argument calibrates the anomaly layer, not the complete fused model.
- **`/` returns 404:** expected; there is no homepage. Use `/health` or `/docs`.
- **API returns 401:** the configured `NIDS_API_KEY` must be sent in the `X-API-Key` request header.
- **A cloud demo is unavailable after idle time:** free hosting may sleep or restart. Confirm the current provider limits and ensure the model artifact is available after restart.

## 11. Important limitations

- Edge-IIoTset is a lab dataset; its results do not directly transfer to a real plant.
- A random 80/20 split can put similar records in both training and test sets.
- The hybrid detector's measured false-positive rate is high.
- The anomaly layer has low attack recall on the recorded test run when used alone.
- The `tshark` command is only a starting point and needs validation for a real capture.
- The service is a prototype, not a certified product, a complete NIDS deployment, or a safety system.
