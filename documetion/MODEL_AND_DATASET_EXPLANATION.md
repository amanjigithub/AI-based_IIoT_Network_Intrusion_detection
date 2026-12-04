# Dataset, Models, Classification, and Evaluation

This note explains the dataset dimensions, train/test split, model choices, attack labels, and evaluation terms used by the IIoT Network Intrusion Detection prototype.

## Dataset size and split

The downloaded Edge-IIoTset ML CSV contains **157,800 rows and 63 columns**. The project removes exact duplicate rows before training:

| Stage | Rows | Columns |
|---|---:|---:|
| Downloaded CSV | 157,800 | 63 |
| After duplicate removal | 156,986 | 63 |
| Training split | 125,588 | 63 raw columns before preprocessing |
| Test split | 31,398 | 63 raw columns before preprocessing |

There are **814 duplicate rows**. The normal training command uses a stratified 80/20 train/test split with a fixed random seed:

```text
156,986 unique rows
  80% training = 125,588 rows
  20% testing  =  31,398 rows
```

“Stratified” means the split preserves approximately the same proportions of each `Attack_type` label in both splits. The training split is used to fit the models and preprocessing; the test split is held aside to measure performance on rows not used for fitting.

### Input columns versus model features

Although the CSV has 63 columns, the model does **not** use all 63 as predictors. Preprocessing removes the label columns (`Attack_type` and `Attack_label`), selected identifier/raw-payload columns, empty columns, and high-cardinality text columns. In the recorded run, this left **46 model feature columns**.

The same 46 selected features are used to transform both train and test rows. `Attack_type` is the target label during training and the ground-truth label for evaluation; it is not an input feature.

The actual selected columns depend on the input data and are stored in the trained model's preprocessing object. Missing numeric values are filled with training medians. Unknown category values are mapped to `-1`.

### Additional split for the anomaly model

The standard train/test split leaves 19,441 normal rows in the training split. The Isolation Forest uses a further split of those normal training rows:

| Purpose | Normal training rows |
|---|---:|
| Fit the Isolation Forest | 15,552 |
| Calibrate its anomaly threshold | 3,889 |

The calibration subset is not the final test set. It is used to select the anomaly threshold based on the `--fpr` option.

> Counts above describe the full-data run without `--max-rows` or `--holdout-attack`. Using either option changes the counts and/or split.

## Attack types in the dataset

After deduplication, the dataset has **15 label classes**: 14 attack types and `Normal`.

| `Attack_type` | Rows after deduplication |
|---|---:|
| Normal | 24,301 |
| DDoS_UDP | 14,498 |
| DDoS_ICMP | 14,090 |
| Ransomware | 10,925 |
| DDoS_HTTP | 10,561 |
| SQL_injection | 10,311 |
| Uploading | 10,269 |
| DDoS_TCP | 10,247 |
| Backdoor | 10,195 |
| Vulnerability_scanner | 10,076 |
| Port_Scanning | 10,071 |
| XSS | 10,052 |
| Password | 9,989 |
| Fingerprinting | 1,001 |
| MITM | 400 |
| **Total** | **156,986** |

The classifier can predict the attack classes represented in its training data. It does not have a dedicated classifier label for an attack type completely excluded from training. The anomaly layer may still flag an unfamiliar record as unusual; this is a possible unknown-attack signal, not proof that the record is malicious.

## Which models are trained, and why?

The training script fits two models, using the same preprocessed feature columns:

### 1. LightGBM multiclass classifier

LightGBM is a gradient-boosted decision-tree model used here for **supervised multiclass classification**. Each training row has a known `Attack_type` label, so it learns to distinguish `Normal` from the 14 labelled attack types.

It is a practical choice for this tabular dataset: decision trees can learn nonlinear relationships between network features, and LightGBM supports multiclass probabilities used by the detector.

At inference time, the code calculates:

```text
P(attack) = 1 - P(Normal)
```

The class with the highest probability is also returned as the predicted type.

### 2. Isolation Forest anomaly detector

Isolation Forest is an **unsupervised anomaly detector** in this project. It is fitted only on normal training rows. Its purpose is to give a second score when traffic looks unlike the normal examples, including traffic that may not match a known attack class.

It is complementary to the classifier, not a replacement for it. It can flag legitimate but unusual traffic, and it can miss attacks that resemble normal traffic.

### What “train” and “test” mean here

- **Training:** fit the LightGBM classifier and Isolation Forest, and learn the preprocessing values from training rows.
- **Testing:** score the held-aside test rows and compare predictions/alerts with their known `Attack_type` labels. Test rows do not fit either model.
- **Holdout-attack experiment:** `--holdout-attack <type>` excludes one entire attack type from classifier training and includes that type in evaluation. This is a separate experiment, not the normal 80/20 split.

## Classifier-only, anomaly-only, and hybrid-fused

These are three evaluation modes over the **same test split**:

| Mode | How an alert is decided | What it measures |
|---|---|---|
| **Classifier only** | Alert if `P(attack) >= 0.5`. | The supervised LightGBM signal by itself. |
| **Anomaly only** | Alert if the Isolation Forest anomaly score is at or above its calibrated threshold. | The normal-only anomaly signal by itself. |
| **Hybrid fused** | `risk = clip(max(P(attack), 0.5 * anomaly_score / threshold), 0, 1)`; alert if `risk >= 0.5`. | The combined detector used for predictions and API responses. |

The word **fused** means the two scores are combined using the rule above. It does not mean the models vote equally: the final risk is the larger of the classifier attack probability and the scaled anomaly contribution.

The default `--fpr 0.005` targets an approximately 0.5% false-positive rate while calibrating the **anomaly-only threshold on calibration normal rows**. It does **not** cap the hybrid model's false-positive rate. A classifier alert can still make a normal row alert in the fused mode.

## Evaluation metrics (“what matrix/metrics do we use?”)

The training script evaluates binary alert performance by grouping all attack labels as **Attack** and `Normal` as **Normal**. It reports:

- **Precision:** of all records flagged as attacks, the fraction that are attacks.
- **Recall / true-positive rate (TPR):** of all actual attack records, the fraction flagged.
- **False-positive rate (FPR):** of all actual normal records, the fraction incorrectly flagged.
- **F1:** a combined score balancing precision and recall.

For known attack classes, it also prints a multiclass classification report and records **macro F1**. Macro F1 calculates F1 per class and averages the class scores equally, so small classes matter as much as larger ones.

A **feature matrix** is the numeric table supplied to a model: in the recorded run, it has 46 columns per row after preprocessing. A **confusion matrix** compares actual labels (rows) with predicted labels (columns). The training script now saves the 15-class matrix in `models/confusion_matrix.csv` and also stores it under `multiclass_confusion_matrix` in `models/metrics.json`.

The matrix below is for the LightGBM multiclass predictions (`pred`) on the standard 31,398-row test split. Rows are actual classes; columns are predicted classes. It contains all 15 labels, including `Normal`. Diagonal cells are correct classifications; off-diagonal cells show which classes were confused. This matrix is **not** the binary classifier-only/anomaly-only/hybrid alert matrix: those three modes are evaluated with the binary metrics above.

| Actual \ Predicted | Backdoor | DDoS_HTTP | DDoS_ICMP | DDoS_TCP | DDoS_UDP | Fingerprinting | MITM | Normal | Password | Port_Scanning | Ransomware | SQL_injection | Uploading | Vulnerability_scanner | XSS |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Backdoor | 1853 | 41 | 0 | 0 | 0 | 18 | 0 | 0 | 0 | 54 | 37 | 0 | 35 | 1 | 0 |
| DDoS_HTTP | 3 | 1724 | 0 | 0 | 0 | 124 | 0 | 17 | 42 | 0 | 0 | 113 | 58 | 4 | 27 |
| DDoS_ICMP | 0 | 0 | 2818 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DDoS_TCP | 0 | 0 | 0 | 2050 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| DDoS_UDP | 0 | 0 | 0 | 0 | 2900 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Fingerprinting | 0 | 14 | 0 | 0 | 0 | 134 | 0 | 0 | 0 | 28 | 20 | 0 | 4 | 0 | 0 |
| MITM | 0 | 0 | 0 | 0 | 0 | 0 | 80 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Normal | 1 | 167 | 0 | 0 | 0 | 74 | 0 | 4126 | 140 | 3 | 11 | 147 | 93 | 2 | 96 |
| Password | 1 | 134 | 0 | 0 | 0 | 50 | 0 | 80 | 1519 | 1 | 2 | 87 | 53 | 3 | 68 |
| Port_Scanning | 12 | 0 | 0 | 0 | 0 | 61 | 0 | 0 | 0 | 1806 | 88 | 0 | 47 | 0 | 0 |
| Ransomware | 5 | 78 | 0 | 0 | 0 | 93 | 0 | 0 | 0 | 97 | 1844 | 0 | 68 | 0 | 0 |
| SQL_injection | 2 | 220 | 0 | 0 | 0 | 51 | 0 | 62 | 85 | 0 | 3 | 1518 | 55 | 1 | 65 |
| Uploading | 8 | 268 | 0 | 0 | 0 | 101 | 0 | 44 | 60 | 137 | 37 | 70 | 1290 | 3 | 36 |
| Vulnerability_scanner | 1 | 29 | 0 | 0 | 0 | 4 | 0 | 7 | 10 | 1 | 2 | 23 | 6 | 1920 | 12 |
| XSS | 1 | 123 | 0 | 0 | 0 | 37 | 0 | 72 | 63 | 2 | 81 | 70 | 57 | 3 | 1502 |

For example, the `Normal` row has 4,126 correct `Normal` predictions on the diagonal; its off-diagonal counts are normal test rows predicted as attacks. In a holdout-attack run, the held-out class remains an actual row but has no predicted column entries because the classifier was not trained to output that class.

### Results from the recorded run

The current `models/metrics.json` contains these results on the 31,398-row test split:

| Mode | Precision | Recall / TPR | FPR | F1 |
|---|---:|---:|---:|---:|
| Classifier only | 97.09% | 99.66% | 16.34% | 98.36% |
| Anomaly only | 99.29% | 11.57% | 0.45% | 20.73% |
| Hybrid fused | 97.01% | 99.66% | 16.75% | 98.32% |

The known-class multiclass macro F1 was 83.33%. The printed classification report for this run showed 86.26% multiclass accuracy.

Interpretation: the hybrid detector caught most attack rows in this test split, but incorrectly flagged **16.75% of normal test rows**. That is a substantial false-alarm rate. The anomaly-only mode had a lower FPR but also detected far fewer attacks. The `--fpr` calibration target should not be confused with the final hybrid FPR.

These numbers describe a lab-dataset experiment, not expected real-world plant performance. Random splitting can place similar records in both train and test data. Evaluate on independent, representative site traffic before making operational claims.

## Source references

- [`train.py`](../train.py): dataset splitting, model fitting, evaluation, and metrics output.
- [`nids_core.py`](../nids_core.py): preprocessing, score fusion, alert threshold, and predictions.
- [`metrics.json`](../models/metrics.json): metrics saved by the recorded training run.
- [`confusion_matrix.csv`](../models/confusion_matrix.csv): readable CSV version of the 15-class matrix.
- [Full project guide](./PROJECT_GUIDE.md): installation, API, Docker, deployment, and industrial safety notes.
- [Edge-IIoTset dataset page](https://www.kaggle.com/datasets/mohamedamineferrag/edgeiiotset-cyber-security-dataset-of-iot-iiot): source for the ML CSV; follow the dataset's current terms.
