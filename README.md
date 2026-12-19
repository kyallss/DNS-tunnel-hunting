# DNS tunnel hunting: covert-channel exfiltration and detection

Multi-layered detection and benchmarking suite for cleartext DNS (`UDP/53`) and encrypted DNS-over-HTTPS (DoH) tunneling. Evaluates four complementary detectors: a flow-based Random Forest classifier, a Zeek + Python heuristic analyzer, Suricata 8.0.9, and Snort 3.10.0.0.

## Repository Structure

```text
dns-tunnel-defense/
├── data/                   # CIRA-CIC-DoHBrw-2020 CSVs & trained model (excluded from Git)
├── figures/                # Generated 300 DPI evaluation charts
├── logs/                   # Per-run Zeek, Suricata, Snort 3 logs & benchmark_runs.csv
├── pcaps/                  # Lab packet captures (p6_benign, p6_dnscat2, p6_iodine)
├── rules/
│   ├── suricata_dns.rules  # 4-rule Suricata 8 signature set
│   └── snort3_dns.rules    # 4-rule Snort 3 signature set
├── scripts/
│   ├── train_rf.py         # Random Forest training & evaluation (DoHBrw-2020)
│   ├── zeek_detector.py    # Shannon entropy, label length & cardinality heuristics
│   ├── run_eval.ps1        # Automated N-run Docker benchmark (Zeek, Suricata, Snort 3)
│   └── plot_results.py     # Figure generation from benchmark CSV and RF model
├── .gitignore
├── requirements.txt
└── README.md
```

## Prerequisites

* **Python 3.12+**
* **Docker Desktop** (Linux containers) with the following images:
  * `zeek/zeek:latest`
  * `jasonish/suricata:latest` (v8.0.9)
  * `ciscotalos/snort3:latest` (v3.10.0.0)
* **PowerShell** (Windows) for `scripts/run_eval.ps1`

## Setup

Create a virtual environment and install the required Python packages:

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Reproducibility

### 1. Train & Evaluate Random Forest (DoH Tunneling)

Place the five `CIRA-CIC-DoHBrw-2020` CSV files (`benign-chrome`, `benign-firefox`, `mal-dnscat2`, `mal-iodine`, `mal-dns2tcp`) in `data/`, then run:

```powershell
python scripts/train_rf.py
```

The script filters strictly to `DoH == True` flows to eliminate Layer 1 data leakage, evaluates the classifier on a stratified 80/20 split, and saves the trained model to `data/rf_dns_tunnel_model.joblib`.

### 2. Run Multi-Run PCAP Evaluation & CPU Benchmark

Place `p6_benign.pcap`, `p6_dnscat2.pcap`, and `p6_iodine.pcap` in `pcaps/`, then run:

```powershell
.\scripts\run_eval.ps1
```

If PowerShell blocks local script execution, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run_eval.ps1
```

This executes $N = 5$ runs per tool per PCAP (using `-C` for Zeek and `-k none` for Suricata/Snort 3 to bypass invalid UDP checksums caused by VirtualBox NIC checksum offloading), exports raw timings to `logs/benchmark_runs.csv`, and prints detection counts.

### 3. Generate Report Figures

```powershell
python scripts/plot_results.py
```

Generates three 300 DPI charts in `figures/`:
* `fig1_performance_benchmark.png` — Wall-clock latency (`real`) and CPU time (`user + sys`) with $\pm 1\sigma$ error bars ($N = 5$).
* `fig2_fp_before_after.png` — Benign false positives on `p6_benign.pcap` before and after threshold tuning.
* `fig3_rf_feature_importance.png` — Top 10 Gini feature importances of the Random Forest classifier (post-leakage removal).

## Detection Logic Overview

* **Random Forest (ML):** Trained on statistical flow features (`PacketLengthMode`, `FlowBytesReceived`, `PacketTimeStandardDeviation`, etc.) from `CIRA-CIC-DoHBrw-2020` (53,860 test DoH flows).
* **Zeek + Python Heuristics (`scripts/zeek_detector.py`):** Flags queries where Shannon entropy $> 3.5$ with subdomain length $> 20$ characters, maximum label length $> 30$ characters, or unique subdomains per base domain $> 50$.
* **Suricata 8.0.9 & Snort 3.10.0.0 (`rules/`):** Four equivalent rules detecting oversized DNS queries/payloads, long hex-encoded labels (`dnscat2`), DNS `NULL` record queries (`QTYPE=10`, `iodine`), and high query rates ($> 150$ queries per 10 seconds per source IP).

## Summary of Results ($N = 5$ runs)

| Detector | Recall (`dnscat2`) | Recall (`iodine`) | FPR (Benign) | Total Latency (`real`) | Total CPU (`user + sys`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Random Forest (ML)** | 100.00% | 100.00% | 0.13% (5 / 3,949) | N/A (offline batch) | N/A (offline batch) |
| **Zeek + Python Heuristics** | 100.00% (313 / 313) | 100.00% (82 / 82) | 0.69% (2 / 288) | $1.819 \pm 0.041\text{ s}$ | $1.369 \pm 0.025\text{ s}$ |
| **Suricata 8.0.9** | 100% (344 alerts) | 100% (111 alerts) | 0.00% (0 alerts) | $1.081 \pm 0.023\text{ s}$ | $0.970 \pm 0.027\text{ s}$ |
| **Snort 3.10.0.0** | 100% (344 alerts) | 100% (109 alerts) | 0.00% (0 alerts) | $0.225 \pm 0.007\text{ s}$ | $0.131 \pm 0.003\text{ s}$ |
