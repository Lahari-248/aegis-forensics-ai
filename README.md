# AegisForensics AI — AI-Based Digital Forensics and Cybercrime Investigation Management System

> **Final-Year B.Tech CSE (Cyber Security) Major Project**

---

## 1. Project Introduction

**AegisForensics AI** is a full-stack, software-based Digital Forensics and Cybercrime Investigation Management System built with Python, Flask, SQLAlchemy, Scikit-Learn, XGBoost, TensorFlow/Keras, SHAP, LIME, and ReportLab. It provides cybercrime investigators with a unified workspace to manage investigation cases, preserve digital evidence with SHA-256 cryptographic hashing and an append-only chain of custody, inspect file metadata and offline URL characteristics, detect phishing URLs using both Machine Learning and Deep Learning models, interpret predictions with Explainable AI (SHAP and LIME), verify evidence integrity, and generate structured PDF forensic investigation reports.

---

## 2. Problem Statement

Modern cybercrime investigations frequently involve phishing infrastructure, deceptive documents, and fragmented digital artifacts. Investigators often rely on disconnected scripts for hashing, metadata inspection, URL triage, and threat classification, increasing the risk of accidental modification of original evidence, incomplete custody records, opaque "black-box" AI predictions, and manual reporting errors. There is a clear need for an integrated, integrity-focused investigation platform that preserves original artifacts, runs non-destructive analyses on isolated working copies, provides transparent AI explanations, and compiles verifiable case reports.

---

## 3. Objectives

- Register and manage cybercrime investigation cases with unique auto-generated Case IDs (`CASE-YYYY-NNNN`).
- Ingest digital evidence (files and suspicious URLs) safely without executing uploaded files or visiting remote suspicious URLs.
- Preserve original evidence in a read-only vault and perform all forensic operations on isolated working copies.
- Calculate SHA-256 cryptographic digests and maintain an append-only Chain of Custody log.
- Extract factual file metadata (Images/EXIF, PDF, DOCX, TXT/CSV/EML, optional ExifTool) and 24 offline lexical URL features.
- Train, evaluate, and compare 5 genuine phishing detection models (**Random Forest**, **XGBoost**, **CNN**, **Bi-LSTM**, **CNN-BiLSTM**) using real evaluation metrics.
- Generate transparent **SHAP** and **LIME** explanations alongside natural-language reasoning derived from actual feature/token contributions.
- Clearly distinguish rule-based heuristic alerts from ML/DL model predictions and automated summaries from manual investigator conclusions.
- Verify cryptographic integrity (`INTEGRITY VERIFIED`, `INTEGRITY MISMATCH`, `VERIFICATION FAILED`) without ever overwriting baseline hashes.
- Generate downloadable PDF investigation reports using ReportLab from actual database records.

---

## 4. Key Features & Modules

1. **Authentication & Dashboard**: Investigator registration, Werkzeug password hashing, protected sessions, CSRF tokens, live case/evidence/detection statistics, and Chart.js visualizations.
2. **Case Management (CRUD)**: Create, search/filter, view, update, and safeguard-protected deletion (requires exact Case ID confirmation and lead investigator authorization).
3. **Digital Evidence Preservation**: Extension, file size, magic-byte validation (blocks PE/ELF binaries), path-traversal prevention, read-only original storage (`uploads/original/`), and separate working copies (`uploads/analysis_copies/`).
4. **Append-Only Chain of Custody**: Chronological audit ledger tracking every preservation, export, analysis, prediction, and verification event.
5. **Digital Forensic & Metadata Examination**: Magic-byte format detection, Shannon entropy, extension-mismatch detection, and factual metadata extraction (Pillow, `pypdf`, `python-docx`, email headers, optional `exiftool`).
6. **Offline URL Analysis & Rule-Based Pattern Identification**: 24 lexical/structural URL features extracted strictly offline + heuristic risk scoring.
7. **AI Phishing Detection & Model Comparison**: Supports UCI PhiUSIIL dataset and custom CSV upload with interactive label-inspection before training; compares RF, XGBoost, CNN, Bi-LSTM, and CNN-BiLSTM on Accuracy, Precision, Recall, F1-score, ROC-AUC, Confusion Matrix, and training time.
8. **Explainable AI (SHAP & LIME)**: `TreeExplainer` + `LimeTabularExplainer` for ML models; `KernelExplainer` + `LimeTextExplainer` for Deep Learning sequence models.
9. **Investigation Findings & Evidence Integrity Verification**: Consolidated automated case summary + manual investigator conclusions + SHA-256 verification alerts.
10. **Automated PDF Report Generation**: Multi-section ReportLab PDF dossier downloadable per case.

---

## 5. Technologies Used

| Layer | Technologies |
|---|---|
| **Frontend** | HTML5, CSS3 (Dark Cyber Theme), JavaScript, Bootstrap 5.3, Bootstrap Icons, Chart.js 4 |
| **Backend** | Python 3.13, Flask 3.1, Flask-Login, Flask-WTF (CSRF), Flask-SQLAlchemy |
| **Database** | SQLite with Foreign-Key enforcement (`PRAGMA foreign_keys=ON`), SQLAlchemy ORM |
| **Machine Learning & DL** | NumPy, Pandas, Scikit-learn (Random Forest), XGBoost, TensorFlow/Keras (CNN, Bi-LSTM, CNN-BiLSTM) |
| **Explainable AI** | SHAP (`TreeExplainer`, `KernelExplainer`), LIME (`LimeTabularExplainer`, `LimeTextExplainer`) |
| **Digital Forensics** | `hashlib` (SHA-256), `mimetypes`, `pathlib`, `Pillow`, `pypdf`, `python-docx`, optional `ExifTool` |
| **PDF & Testing** | ReportLab 5, Pytest 9 |

---

## 6. System Architecture

```text
+-------------------------------------------------------------------------+
|                    Browser UI (Dark Cyber Theme / Bootstrap 5)          |
|  Login | Dashboard | Cases | Evidence | Custody | Forensics | AI/XAI    |
+------------------------------------+------------------------------------+
                                     | HTTPS / CSRF-Protected Flask Routes
                                     v
+-------------------------------------------------------------------------+
|                         Flask Application (app.py)                      |
|  auth | cases | evidence | custody | forensics | url | ai | integrity   |
+---+--------------------+-----------------------+--------------------+---+
    |                    |                       |                    |
    v                    v                       v                    v
+--------+      +----------------+      +----------------+     +------------+
| SQLite |      | Evidence Vault |      | ML/DL & XAI    |     | ReportLab  |
| 11 ORM |      | original/ (RO) |      | RF/XGB + Keras |     | PDF Engine |
| Tables |      | analysis_copies|      | SHAP + LIME    |     | (reports/) |
+--------+      +----------------+      +----------------+     +------------+
```

---

## 7. Folder Structure

```text
Major/
├── app.py
├── config.py
├── requirements.txt
├── README.md
├── database/
│   ├── db.py
│   └── models.py
├── modules/
│   ├── authentication.py
│   ├── case_management.py
│   ├── chain_of_custody.py
│   ├── evidence_management.py
│   ├── explainable_ai.py
│   ├── file_analysis.py
│   ├── file_signatures.py
│   ├── findings.py
│   ├── hashing.py
│   ├── integrity_verification.py
│   ├── metadata_extraction.py
│   ├── model_training.py
│   ├── phishing_detection.py
│   ├── report_generation.py
│   ├── security_utils.py
│   ├── suspicious_patterns.py
│   └── url_analysis.py
├── ml_models/
│   ├── train_models.py
│   ├── preprocessing/
│   │   └── url_features.py
│   └── saved_models/
├── datasets/
│   └── phiusiil_phishing_urls.csv
├── templates/
├── static/
│   ├── css/cyber_theme.css
│   └── js/app.js
├── uploads/
│   ├── original/
│   └── analysis_copies/
├── reports/
└── tests/
```

---

## 8. Database Design (11 SQLAlchemy Tables)

1. `users` — Investigator accounts, hashed passwords, badge IDs, departments.
2. `cases` — Investigation dossiers (`case_code`, priority, status, lead investigator FK).
3. `evidence` — File & URL evidence records (`evidence_code`, original path, working copy path, `sha256_hash`).
4. `custody_logs` — Append-only Chain of Custody history linked to `evidence`, `cases`, and `users`.
5. `forensic_analysis` — Magic bytes, entropy, extension mismatch, extracted metadata JSON, rule-based indicators.
6. `url_analysis` — Offline parsed URL components, 24-feature vector JSON, rule-based indicators.
7. `ai_predictions` — Model verdict (`0=Legitimate, 1=Phishing`), confidence, SHAP JSON, LIME JSON, natural-language explanation.
8. `model_performance` — Actual evaluation metrics (`accuracy`, `precision`, `recall`, `f1_score`, `roc_auc`, `confusion_matrix`, `training_time_sec`, `is_best_model`).
9. `investigation_findings` — Automated case snapshots + manual investigator conclusions.
10. `integrity_verification` — SHA-256 verification history (`INTEGRITY VERIFIED`, `INTEGRITY MISMATCH`, `VERIFICATION FAILED`).
11. `investigation_reports` — Generated PDF metadata, file paths, and report SHA-256 digests.

---

## 9. Installation & Environment Setup

### Prerequisites
- Python 3.11+ (tested on Python 3.13.2)
- Optional: `exiftool` binary on system `PATH` for extended tag extraction (native Python extractors run automatically if absent).

### Setup Steps
```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment variables (optional for development; required in production)
copy .env.example .env
```

---

## 10. Dataset Setup & Model Training

The project uses the public **UCI PhiUSIIL Phishing URL Dataset** (`datasets/phiusiil_phishing_urls.csv`, 235,795 rows).

> **Label Verification Note**: Inspection of `phiusiil_phishing_urls.csv` shows raw `label=1` corresponds to Legitimate URLs and raw `label=0` corresponds to Phishing URLs. The training pipeline explicitly maps raw `1 -> 0 (Legitimate)` and raw `0 -> 1 (Phishing)` to conform to the canonical `0 = Legitimate, 1 = Phishing` convention.

To train all 5 models (Random Forest, XGBoost, CNN, Bi-LSTM, CNN-BiLSTM) and persist metrics to SQLite:

```powershell
.venv\Scripts\python.exe -m ml_models.train_models --max-samples 24000 --epochs 6
```

You can also upload and inspect any custom CSV dataset directly inside the **Model Comparison** page (`/model-comparison`) before launching training.

### Latest Verified Training Run (`RUN-20261217-140721-0190f7` on 24,000 stratified URLs)

| Model | Family | Accuracy | Precision | Recall | F1-Score | ROC-AUC | Train Time |
|---|---|---|---|---|---|---|---|
| **CNN** *(Best Ranked)* | DL | 0.9990 | 1.0000 | 0.9976 | **0.9988** | 0.9992 | 37.15s |
| **CNN-BiLSTM** | DL | 0.9988 | 1.0000 | 0.9971 | 0.9985 | 0.9994 | 99.37s |
| **Random Forest** | ML | 0.9958 | 0.9995 | 0.9907 | 0.9951 | 0.9990 | 0.59s |
| **XGBoost** | ML | 0.9954 | 0.9990 | 0.9902 | 0.9946 | 0.9981 | 1.50s |
| **Bi-LSTM** | DL | 0.9940 | 1.0000 | 0.9859 | 0.9929 | 0.9986 | 155.13s |

*(Best-model ranking uses a composite score over F1-score, ROC-AUC, and Recall rather than accuracy alone.)*

---

## 11. Running the Application

```powershell
.venv\Scripts\python.exe app.py
```

Open `http://127.0.0.1:5000` in your browser, register an investigator account, and follow the end-to-end investigation workflow.

---

## 12. Running Automated Tests

```powershell
.venv\Scripts\python.exe -m pytest -v tests/
```

The test suite verifies authentication, case CRUD & deletion safeguards, evidence upload validation, SHA-256 hashing, path-traversal prevention, append-only chain of custody, metadata extraction, extension-mismatch detection, offline URL analysis, model training & comparison, SHAP/LIME explainability, integrity verification (verified, mismatch, failed), investigation findings, and PDF report generation.

---

## 13. Screenshots Placeholders (For Project Report / Viva)

- `[Screenshot 1] Investigator Login & Registration Console`
- `[Screenshot 2] Cybercrime Investigation Dashboard with Chart.js Analytics`
- `[Screenshot 3] Case Dossier & Preserved Digital Evidence Vault`
- `[Screenshot 4] Append-Only Chain of Custody Ledger`
- `[Screenshot 5] Digital Forensic & Metadata Examination Results`
- `[Screenshot 6] Offline URL Feature Extraction & Rule-Based Indicators`
- `[Screenshot 7] ML/DL Model Comparison Dashboard`
- `[Screenshot 8] SHAP & LIME Explainable AI Breakdown`
- `[Screenshot 9] Evidence Integrity Verification Alert & PDF Report Preview`

---

## 14. Future Enhancements

- Support YARA rule scanning on isolated file working copies.
- Asynchronous background worker queue (Celery/RQ) for large-scale dataset training runs.
- Role-based multi-agency case sharing and cryptographic digital signatures (PGP/X.509) on exported PDF reports.
- STIX/TAXII threat-intelligence export for confirmed indicators of compromise.
