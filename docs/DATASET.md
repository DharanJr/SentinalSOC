# CICIDS2017 Dataset Inspection & Empirical Analysis Report

## Overview

A complete empirical inspection of the raw dataset files under `datasets/CICIDS2017/raw/` was conducted. Both dataset subsets (**MachineLearningCVE** and **TrafficLabelling**) have been analyzed directly from the raw files on disk.

No files under `datasets/CICIDS2017/raw/` were modified, moved, or deleted during this inspection.

---

## 1. MachineLearningCVE Dataset Inspection

**Location**: `datasets/CICIDS2017/raw/MachineLearningCVE/`  
**Purpose**: Primary dataset for **Module 3 (AI Threat Detection / Random Forest)**.

### File List & Dimensions

| File Name | File Size | Total Rows | Columns | Duplicate Rows |
|---|---|---|---|---|
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | 73.55 MB | 225,745 | 79 | 2,633 |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 73.34 MB | 286,467 | 79 | 72,353 |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | 55.62 MB | 191,033 | 79 | 6,888 |
| `Monday-WorkingHours.pcap_ISCX.csv` | 168.73 MB | 529,918 | 79 | 26,935 |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | 79.25 MB | 288,602 | 79 | 35,630 |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | 49.61 MB | 170,366 | 79 | 6,066 |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | 128.82 MB | 445,909 | 79 | 24,065 |
| `Wednesday-workingHours.pcap_ISCX.csv` | 214.74 MB | 692,703 | 79 | 81,909 |
| **TOTAL** | **883.66 MB** | **2,830,743** | **79** | **256,479** |

### Metadata & Identification Columns Check

- **Source IP Column**: `NOT PRESENT`
- **Destination IP Column**: `NOT PRESENT`
- **Source Port Column**: `NOT PRESENT`
- **Destination Port Column**: `'Destination Port'` (Present)
- **Timestamp Column**: `NOT PRESENT`
- **Flow ID Column**: `NOT PRESENT`
- **Label Column Name**: `'Label'` (Present in all 8 files)

### Class Distribution (MachineLearningCVE)

- **BENIGN Records**: 2,273,097 (80.30%)
- **ATTACK Records**: 557,646 (19.70%)

| Category | Record Count | Percentage |
|---|---|---|
| `BENIGN` | 2,273,097 | 80.30% |
| `DoS Hulk` | 231,073 | 8.16% |
| `PortScan` | 158,930 | 5.61% |
| `DDoS` | 128,027 | 4.52% |
| `DoS GoldenEye` | 10,293 | 0.36% |
| `FTP-Patator` | 7,938 | 0.28% |
| `SSH-Patator` | 5,897 | 0.21% |
| `DoS slowloris` | 5,796 | 0.20% |
| `DoS Slowhttptest` | 5,499 | 0.19% |
| `Bot` | 1,966 | 0.07% |
| `Web Attack - Brute Force` | 1,507 | 0.05% |
| `Web Attack - XSS` | 652 | 0.02% |
| `Infiltration` | 36 | 0.00% |
| `Web Attack - Sql Injection` | 21 | 0.00% |
| `Heartbleed` | 11 | 0.00% |

### Missing & Invalid Values (MachineLearningCVE)

- **Missing (NaN) Values**: 1,358 in `Flow Bytes/s`
- **Infinite (`inf` / `-inf`) Values**:
  - `Flow Bytes/s`: 1,509
  - `Flow Packets/s`: 2,867
- **Column Consistency**: All 8 files have identical 79 column names.

### Module 3 Suitability Verdict
- **VERDICT: SUITABLE FOR MODULE 3 (AI Threat Detection)**
- **Rationale**: `MachineLearningCVE` contains 78 statistical numerical features (packet counts, flow duration, IAT, flag counts, window sizes) and a consistent target `Label` column across all 8 files. Missing and infinite values represent <0.1% of records and can be handled during preprocessing. It provides 2.83 million labeled flow samples ideal for training the Random Forest classifier.

---

## 2. TrafficLabelling Dataset Inspection

**Location**: `datasets/CICIDS2017/raw/TrafficLabelling/`  
**Purpose**: Primary dataset for **Module 4 (Attack Investigation / NetworkX Attack Graph)**.

### File List & Dimensions

| File Name | File Size | Total Rows | Columns | Duplicate Rows |
|---|---|---|---|---|
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | 91.65 MB | 225,745 | 85 | 2,633 |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 97.16 MB | 286,467 | 85 | 72,353 |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | 71.89 MB | 191,033 | 85 | 6,888 |
| `Monday-WorkingHours.pcap_ISCX.csv` | 256.20 MB | 529,918 | 85 | 26,935 |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | 103.69 MB | 288,602 | 85 | 288,602 |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | 87.77 MB | 170,366 | 85 | 6,066 |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | 166.60 MB | 445,909 | 85 | 24,065 |
| `Wednesday-workingHours.pcap_ISCX.csv` | 272.41 MB | 692,703 | 85 | 81,909 |
| **TOTAL** | **1,147.37 MB** | **3,119,345** | **85** | **509,451** |

> *Note*: `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` in `TrafficLabelling` contains 288,602 trailing empty/NaN rows at the end of the file. When dropped, the valid row count matches `MachineLearningCVE` exactly (2,830,743 rows).

### Metadata & Identification Columns Check

- **Source IP Column**: `'Source IP'` (Present)
- **Destination IP Column**: `'Destination IP'` (Present)
- **Source Port Column**: `'Source Port'` (Present)
- **Destination Port Column**: `'Destination Port'` (Present)
- **Timestamp Column**: `'Timestamp'` (Present)
- **Flow ID Column**: `'Flow ID'` (Present)
- **Label Column Name**: `'Label'` (Present in all 8 files)

### Class Distribution (TrafficLabelling)

- **BENIGN Records**: 2,273,097 (72.87%)
- **ATTACK Records**: 557,646 (17.88%)
- **Trailing NaN Rows**: 288,602 (9.25%)

| Category | Record Count | Percentage |
|---|---|---|
| `BENIGN` | 2,273,097 | 72.87% |
| `NaN` (Trailing blank rows) | 288,602 | 9.25% |
| `DoS Hulk` | 231,073 | 7.41% |
| `PortScan` | 158,930 | 5.09% |
| `DDoS` | 128,027 | 4.10% |
| `DoS GoldenEye` | 10,293 | 0.33% |
| `FTP-Patator` | 7,938 | 0.25% |
| `SSH-Patator` | 5,897 | 0.19% |
| `DoS slowloris` | 5,796 | 0.19% |
| `DoS Slowhttptest` | 5,499 | 0.18% |
| `Bot` | 1,966 | 0.06% |
| `Web Attack - Brute Force` | 1,507 | 0.05% |
| `Web Attack - XSS` | 652 | 0.02% |
| `Infiltration` | 36 | 0.00% |
| `Web Attack - Sql Injection` | 21 | 0.00% |
| `Heartbleed` | 11 | 0.00% |

### Missing & Invalid Values (TrafficLabelling)

- **Trailing Blank Rows**: 288,602 rows in `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` have `NaN` across all columns.
- **Missing (`NaN`) Values**:
  - Metadata columns (`Source IP`, `Destination IP`, `Flow ID`, `Timestamp`, etc.): 288,602 (from trailing blank rows).
  - `Flow Bytes/s`: 289,960 (288,602 trailing NaNs + 1,358 data NaNs).
- **Infinite (`inf` / `-inf`) Values**:
  - `Flow Bytes/s`: 1,509
  - `Flow Packets/s`: 2,867
- **Column Consistency**: All 8 files have identical 85 column names.

### Module 4 Suitability Verdict
- **VERDICT: SUITABLE FOR MODULE 4 (Attack Investigation & NetworkX Graph)**
- **Rationale**: `TrafficLabelling` contains the network topology identifiers (`Source IP`, `Destination IP`, `Source Port`, `Destination Port`, `Timestamp`, `Flow ID`) required by Module 4 (`attack_investigation.py`) to build directed graphs of host communications using `NetworkX` and trace attack paths. Dropping the trailing 288,602 blank rows leaves 2,830,743 valid flows with full IP-level metadata.

---

## 3. Verified Folder Structure

```
datasets/CICIDS2017/
├── raw/
│   ├── MachineLearningCVE/
│   │   ├── Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv              (73.55 MB,  225,745 rows, 79 cols)
│   │   ├── Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv          (73.34 MB,  286,467 rows, 79 cols)
│   │   ├── Friday-WorkingHours-Morning.pcap_ISCX.csv                     (55.62 MB,  191,033 rows, 79 cols)
│   │   ├── Monday-WorkingHours.pcap_ISCX.csv                             (168.73 MB, 529,918 rows, 79 cols)
│   │   ├── Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv   (79.25 MB,  288,602 rows, 79 cols)
│   │   ├── Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv        (49.61 MB,  170,366 rows, 79 cols)
│   │   ├── Tuesday-WorkingHours.pcap_ISCX.csv                            (128.82 MB, 445,909 rows, 79 cols)
│   │   └── Wednesday-workingHours.pcap_ISCX.csv                          (214.74 MB, 692,703 rows, 79 cols)
│   └── TrafficLabelling/
│       ├── Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv              (91.65 MB,  225,745 rows, 85 cols)
│       ├── Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv          (97.16 MB,  286,467 rows, 85 cols)
│       ├── Friday-WorkingHours-Morning.pcap_ISCX.csv                     (71.89 MB,  191,033 rows, 85 cols)
│       ├── Monday-WorkingHours.pcap_ISCX.csv                             (256.20 MB, 529,918 rows, 85 cols)
│       ├── Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv   (103.69 MB, 288,602 rows, 85 cols)
│       ├── Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv        (87.77 MB,  170,366 rows, 85 cols)
│       ├── Tuesday-WorkingHours.pcap_ISCX.csv                            (166.60 MB, 445,909 rows, 85 cols)
│       └── Wednesday-workingHours.pcap_ISCX.csv                          (272.41 MB, 692,703 rows, 85 cols)
└── processed/
```

- **Confirmation**: `MachineLearningCVE` is fully intact at `datasets/CICIDS2017/raw/MachineLearningCVE/` with all 8 original CSV files present and readable.
- **Confirmation**: `TrafficLabelling` is fully intact at `datasets/CICIDS2017/raw/TrafficLabelling/` with all 8 original CSV files present and readable.
- **No files modified, moved, or deleted under `raw/`.**
