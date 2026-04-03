# GapMate — AI-Powered Compliance Gap Analyzer

GapMate is a web application that analyzes organizational policy documents against industry compliance frameworks and generates AI-powered remediation recommendations. Upload a PDF policy document, select a framework, and instantly see which controls are covered, partially covered, or missing — along with actionable steps to close the gaps.

---

## Features

- **Multi-Framework Support** — Analyze against three major frameworks:
  - ISO 27001 — Information Security Management
  - NIST CSF 2.0 — Cybersecurity Framework
  - ISO/IEC 29100:2024 — Privacy Framework
- **PDF Policy Analysis** — Upload any PDF policy document for automated text extraction and NLP-based control matching
- **Gap Analysis Engine** — Keyword-based NLP matching classifies each control as Covered, Partial, or Missing
- **AI Recommendations** — Google Gemini generates tailored remediation steps for each gap
- **Visual Reports** — Color-coded statistics and control-by-control breakdown with Chart.js
- **Export Options** — Download results as PDF or CSV
- **Dark / Light Theme** — Toggle between Navy Pro and Coder Dark modes

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3, Flask, Flask-Session |
| NLP | spaCy (`en_core_web_sm`) |
| PDF Extraction | PyMuPDF (fitz) |
| AI Recommendations | Google Gemini 2.0 Flash Lite |
| PDF Generation | ReportLab |
| Frontend | HTML5, CSS3, Vanilla JS, Chart.js, Font Awesome |

---

## Project Structure

```
GapMate/
├── app.py                        # Main Flask application
├── requirements.txt              # Python dependencies
├── iso_27001_controls.json       # ISO 27001 control definitions
├── nist_csf_controls.json        # NIST CSF 2.0 control definitions
├── iso_iec_29100_controls.json   # ISO/IEC 29100:2024 control definitions
└── templates/
    ├── index.html                # Landing page & file upload
    ├── report.html               # Gap analysis results
    └── recommendations.html      # AI-powered recommendations
```

---

## Getting Started

### Prerequisites

- Python 3.9+
- A [Google Gemini API key](https://aistudio.google.com/app/apikey)

### Installation

```bash
# Clone the repository
git clone https://github.com/your-username/GapMate.git
cd GapMate

# Create and activate a virtual environment
python -m venv venv
source venv/bin/activate        # macOS/Linux
venv\Scripts\activate           # Windows

# Install dependencies
pip install -r requirements.txt
```

### Configuration

Create a `.env` file in the project root:

```
GEMINI_API_KEY=your_gemini_api_key_here
```

### Run

```bash
python app.py
```

Then open [http://localhost:5000](http://localhost:5000) in your browser.

---

## How It Works

1. **Select a framework** — Choose ISO 27001, NIST CSF 2.0, or ISO/IEC 29100:2024
2. **Upload a PDF** — Drag and drop or browse for your policy document
3. **Analysis runs** — spaCy tokenizes the text; keywords are matched against control definitions
4. **View results** — Controls are classified:
   - **Covered** — ≥50% of control keywords matched
   - **Partial** — >0% but <50% matched
   - **Missing** — No keywords matched
5. **Get recommendations** — Click through to AI-generated remediation steps
6. **Export** — Download the report as PDF or CSV

---

## Supported Frameworks

### ISO 27001 — Information Security Management
Covers 93 controls across organizational, people, physical, and technological domains (ISO/IEC 27001:2022 Annex A).

### NIST CSF 2.0 — Cybersecurity Framework
Covers controls across six core functions: Govern, Identify, Protect, Detect, Respond, and Recover.

### ISO/IEC 29100:2024 — Privacy Framework
Covers 11 privacy principles for the protection of Personally Identifiable Information (PII) in ICT systems:

| Control ID | Principle |
|---|---|
| 29100-6.2 | Consent and Choice |
| 29100-6.3 | Purpose Legitimacy and Specification |
| 29100-6.4 | Collection Limitation |
| 29100-6.5 | Data Minimization |
| 29100-6.6 | Use, Retention and Disclosure Limitation |
| 29100-6.7 | Accuracy and Quality |
| 29100-6.8 | Openness, Transparency and Notice |
| 29100-6.9 | Individual Participation and Access |
| 29100-6.10 | Accountability |
| 29100-6.11 | Information Security |
| 29100-6.12 | Privacy Compliance |

---

## Environment Variables

| Variable | Description | Required |
|---|---|---|
| `GEMINI_API_KEY` | Google Gemini API key for AI recommendations | Yes |

---

## License

This project is for educational and demonstration purposes. Framework definitions are based on publicly available ISO/IEC and NIST standards documentation.
