# Viva notes

Points to say (and defend) in the viva. Every number here comes from a real run; anything not yet
measured is marked **PENDING** and must not be quoted until it is filled in.

---

## Risk prediction model (module 2)

**What it is:** XGBoost trained from scratch to predict whether a CVE will be exploited in real attacks.

- **Data:** 3,15,610 CVEs from NVD (2016 onwards, those with a CVSS v3 vector). Label = 1 if the CVE is in
  CISA's Known Exploited Vulnerabilities list, else 0. Only 1,577 are exploited (about 0.5%).
- **Split by time, not at random:** trained on the oldest 80%, tested on the newest 20% (May–Nov 2026),
  because the real use is predicting for CVEs the model has never seen.
- **No cheating (leakage):** fields NVD adds only after an attack is known (CISA tags, the SSVC
  "exploitation" field, reference links) are deliberately not used.
- **Why accuracy is the wrong metric:** a model that always says "safe" scores over 99% accuracy. We report
  precision, recall, F1, PR-AUC, and "share of attacked CVEs caught in the top 1% / 5%".
- **Result:** ranked by our XGBoost model, the top 1% of new CVEs contains **18%** of the ones later
  attacked, versus **11%** when ranked by CVSS score alone. PR-AUC **0.039** vs **0.011** for CVSS.
  (Source: `ai-engine/out/metrics.csv`.)
- **Three models compared:** Logistic Regression, Random Forest, XGBoost. XGBoost was best.
- **EPSS comparison, stated honestly:** EPSS scores far higher, but we used *today's* EPSS scores, which
  already include attacks seen after each CVE was published. So EPSS is shown as an upper reference with
  hindsight, not a fair head-to-head baseline.
- **Explainable AI:** SHAP shows why each score is high, e.g. "Can be attacked over the network",
  "No login needed". The SHAP chart is `ai-engine/out/shap_summary.png`.
- **Runs on CPU:** XGBoost trains in about 20 minutes on a laptop CPU and predicts in milliseconds;
  no GPU needed.

---

## Attack-type classifier (module 3, NLP)

**What it is:** reads a CVE's description and predicts one of 8 attack types (Code execution, Memory
corruption, Injection, Web attack, Information disclosure, Access control bypass, Denial of service,
File access).

- **Labels without manual work:** each CVE's CWE code (its type of programming mistake) is grouped into
  an attack type (`ai-engine/attack_types.py`). The model never sees the CWE code, only the text.
- **"Why not just use the CWE code?":** 18% of CVEs have no useful CWE (missing or generic, like
  "improper input validation"); new CVEs often get their CWE late, while the description exists from
  day one; and understanding descriptions is the NLP objective.
- **Pretrained vs from scratch:** XGBoost (module 2) was trained from scratch. DistilBERT is a pretrained
  66-million-parameter transformer that already understands English, fine-tuned for our 8 classes.
- **Training setup:** fine-tuned on a balanced sample of 16,000 CVEs (2,000 per type), 1 epoch, AdamW,
  learning rate 5e-5 with linear warmup, on CPU. Tested on 4,000 of the newest CVEs.
- **Fair comparison:** a TF-IDF + Logistic Regression baseline trained on (a) all labelled CVEs and
  (b) the exact same 16,000 CVEs as DistilBERT.
- **Results:** PENDING (from `ai-engine/out/attack_metrics.csv` once training finishes).

### Quantization for deployment

- **Claim to make:** "We quantized the model about 4× smaller for deployment on a 1 GB server, with
  minimal accuracy loss."
- **Why:** the server has 1 GB RAM; DistilBERT with PyTorch needs roughly 1 GB on its own. Converting to
  ONNX and storing weights as 8-bit instead of 32-bit removes PyTorch and shrinks the model.
- **Model size before → after:** PENDING
- **Accuracy / macro F1 before → after (same 4,000 test CVEs):** PENDING
- **RAM used on the server:** PENDING

---

## System and deployment

- **Architecture:** Node.js API + BullMQ/Redis job queue + Trivy scanner + Python AI engine (FastAPI),
  PostgreSQL on Neon. The AI engine is a second server on the same machine because the models are Python.
- **Runs on a free 1 GB Oracle Cloud server** with Docker Compose, 4 GB swap, one scan at a time.
- **HTTPS** via nginx and a free Let's Encrypt certificate; only the API is reachable from the internet.
- **CI/CD:** merging into `main` runs GitHub Actions: build, test, then deploy to the server over SSH.
