# 🌫️ Project FOGGY

**FortiGate Obfuscation & Generative Guard sYstem**

Anonymize FortiGate configuration backups with [Microsoft Presidio](https://github.com/microsoft/presidio) before sharing them with AI assistants or third parties. Fully local, no cloud needed.

---

## ✨ Features

- 🔒 **Anonymize** — Replaces IPs, secrets, hostnames, serials, and DDNS domains with consistent aliases
- 🔍 **Diff Viewer** — Side-by-side web UI with sync scroll, search, and blue/green theme
- 📋 **Copy All** — One-click copy of original or anonymized content
- ⬇️ **Export** — Download the anonymized `.conf` directly from the browser
- 🔄 **De-anonymize** — Restore AI responses back to real values using the audit report

---

## 🚀 Quick Install

### Windows (Easy)
1. Double-click `setup_windows.bat`.
2. To start the interface, double-click `start_viewer.bat`.

### Linux / Mac / CLI
```bash
# Clone and enter
cd Foggy

# One-command setup (installs deps + spaCy model + creates data dirs)
python setup.py
```

---

## 📁 Project Structure

```
Foggy/
├── src/
│   ├── anonymize.py        ← Anonymizes .conf files
│   ├── deanonymize.py      ← Restores AI responses
│   └── viewer.py           ← Local web UI (main entry point)
├── tests/
│   └── test_presidio.py
├── data/                   ← (gitignored)
│   ├── input/              ← Drop your .conf backups here
│   ├── anonymized/         ← Anonymized outputs
│   ├── ai-responses/       ← AI responses (with aliases)
│   └── restored/           ← De-anonymized responses
├── reports/                ← (gitignored) audit maps
├── .gitignore
├── requirements.txt
└── setup.py
```

---

## 🔧 Usage

### Option A — Web UI (recommended)

```bash
python src/viewer.py
# Opens http://localhost:8765 in your browser
```

1. Drop a `.conf` file onto the upload zone
2. Click **🔒 Anonymize**
3. Review the blue/green diff
4. Click **⬇ Export Anonymized** to download the safe copy

---

## 🛡️ What Gets Anonymized

- IPv4 addresses
- ENC secrets
- Hostnames
- DDNS domains
- Serial numbers
- FMG IPs
- Subnet masks

---

## ⚠️ Security Notes

- The `data/` and `reports/` folders are **gitignored** — they are never committed
- The audit report in `reports/` contains the real alias↔value map — **keep it local and secure**
- This tool is designed for local use only.

---

## 📄 License

MIT.
