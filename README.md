# QR Safety Scoring System  
A modular prototype for detecting malicious or suspicious QR-linked URLs using heuristic scoring and VirusTotal reputation checks.

---

## 📌 Overview

This project provides a research-grade and prototype implementation of a **QR code URL safety scoring system**.  
It is designed for:

- Cybersecurity projects and academic research  
- Jupyter notebook experimentation  
- CLI-based scanning tools  
- Pre-production URL threat scoring pipelines  

The system evaluates decoded URLs using local heuristics and (optionally) checks them against the **VirusTotal URL Analysis API**.

---

## 🔍 How It Works

### 1. Input  
A decoded URL string. (QR decoding is assumed completed earlier.)

---

### 2. Local Heuristic Scoring

The system applies weighted checks:

| Signal | Description | Effect |
|--------|-------------|--------|
| **TLD Check** | `.gov`, `.edu`, `.org` = safer; `.xyz`, `.ru`, `.tk` = risky | ±20–40 |
| **IP Host** | URL uses raw IP instead of domain | +50 |
| **URL Shorteners** | bit.ly, tinyurl, t.co, etc. | +40 |
| **Query Parameters** | excessive parameters or long queries | +10–20 |
| **HTTPS vs HTTP** | HTTPS reduces score; HTTP increases score | −10 / +20 |
| **Suspicious Keywords** | login, verify, auth, secure, payment… | +25 |

The final risk score ranges **0–100**.

---

### 3. Local Band Assignment

| Score Range | Band | Meaning |
|-------------|------|---------|
| **0–20** | GREEN | Low-risk → automatically allowed |
| **21–60** | YELLOW | Suspicious → triggers API verification |
| **61–100** | RED | High-risk → blocked unless overridden |

---

### 4. VirusTotal URL Analysis (Optional)

If the user provides a **VirusTotal API key**, the system queries:

- malicious classifications  
- suspicious detections  
- harmless / undetected verdicts  

VirusTotal results can escalate a URL into **RED-HARD** (confirmed malicious).

If no API key is present, the system runs fully offline using heuristics only.

---

### 5. Final Output

The system produces one of four final user-facing messages:

| Band | User Message |
|------|---------------|
| **GREEN** | “Proceed” |
| **YELLOW** | “Verified, low confidence threat — proceed with notice” |
| **RED** | “High threat — blocked unless override” |
| **RED-HARD** | “Malicious confirmed — logged anonymously” |

A detailed signal breakdown is printed for research and debugging.

---

## 📁 Repository Structure

```
qr-safety-scoring/
│
├── qr_scoring.py         # Main executable script
├── README.md             # Documentation
├── requirements.txt      # Dependencies
│
└── notebook/
    └── qr_scoring.ipynb  # Jupyter research notebook
```

---

## 🛠 Installation

### Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/qr-safety-scoring.git
cd qr-safety-scoring
```

### Install dependencies

```bash
pip install -r requirements.txt
```

---

## 🔑 VirusTotal Setup (Optional)

Set your API key:

### Linux/macOS

```bash
export VT_API_KEY="YOUR_API_KEY"
```

### Windows PowerShell

```powershell
$env:VT_API_KEY = "YOUR_API_KEY"
```

If no key is set, the system defaults to offline-only scoring.

---

## ▶️ Running the Tool

### Default: runs sample URLs

```bash
python qr_scoring.py
```

### Scan specific URLs

```bash
python qr_scoring.py https://fiu.edu http://example.xyz/login
```

---

## 📓 Jupyter Notebook Workflow

Use the notebook for:

- modifying heuristic weight values  
- testing dozens of URLs at once  
- generating tables and graphs for academic analysis  
- experimenting without rewriting the CLI tool  

The notebook imports the same functions used by the CLI script.

---

## 🔒 Security Considerations

- No URLs are uploaded anywhere unless a VirusTotal API key is set.  
- Respect organizational policies before sending real URLs to VirusTotal.  
- VirusTotal submissions are stored by VT and visible to the community.

---

## 🧭 Roadmap

- Add Google Safe Browsing v5 support  
- Add URLScan.io integration  
- Add unit tests (pytest)  
- Add CSV/JSON report output  
- Add colored output for CLI  

---

## 🤝 Contributing

Pull requests and issue reports are welcome.  
New heuristics, weights, or integrations are especially valuable.

---

## 📜 License

MIT License (recommended).  
(Add LICENSE file if not present.)

