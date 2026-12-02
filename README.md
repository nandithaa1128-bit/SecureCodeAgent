# SecureCodeAgent
# # 🔐 SecureCodeAgent

### AI-Assisted Python Vulnerability Detection, Self-Repair and Patch Verification

SecureCodeAgent is an agentic AI-powered web application that detects security vulnerabilities in Python code, generates context-aware repairs using a Large Language Model (LLM), and independently verifies the generated patches.

Instead of stopping at vulnerability detection, SecureCodeAgent follows a feedback-driven workflow:

**Detect → Understand → Repair → Verify → Retry**

[GitHub Repository](https://github.com/nandithaa1128-bit/SecureCodeAgent)

---

## 🚀 Key Features

- **Automated Vulnerability Detection:** Uses Bandit to identify security issues in Python source code.
- **Context-Aware Analysis:** Uses AST-based context extraction, related finding groups and remediation guidance.
- **AI-Powered Code Repair:** Uses the Groq API to generate improved Python code.
- **Root-Cause-Based Prompting:** Uses optimized prompts to address underlying security problems rather than isolated warning messages.
- **Independent Patch Verification:** Checks Python syntax and performs a fresh Bandit security scan.
- **Differential Security Analysis:** Identifies resolved, unresolved and newly introduced findings.
- **Feedback-Based Retry:** Uses verification feedback to guide another repair attempt, with a maximum of two repair attempts.
- **Interactive Web Interface:** Provides file upload, scan results, repair interaction, verification results and evaluation views.
- **Original Code Preservation:** Saves repaired versions separately instead of overwriting the uploaded source.

---

## 🏗️ Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19, Vite |
| Backend | Python, FastAPI, Uvicorn |
| Vulnerability Detection | Bandit |
| AI Repair | Groq API |
| LLM | openai/gpt-oss-120b |
| Syntax Verification | Python AST |
| Functional Testing | pytest |
| Configuration | python-dotenv |

---

## 🔄 How It Works

1. **Upload:** The user uploads a Python `.py` file.
2. **Validate:** The backend validates the file type, size and encoding.
3. **Detect:** Bandit scans the source code and generates vulnerability findings.
4. **Understand:** The system extracts AST context, source information and remediation guidance.
5. **Repair:** The Groq-hosted LLM generates a candidate repaired version.
6. **Validate Patch:** The generated source is checked before being saved.
7. **Verify:** The verifier checks syntax, rescans using Bandit and compares findings.
8. **Retry:** If verification fails, the user can choose to retry using verification feedback.
9. **Report:** The application displays the repair result and verification report.

---

## 📂 Project Structure

```text
SecureCodeAgent/
│
├── backend/
│   ├── main.py
│   └── pipeline.py
│
├── detection/
│   └── detector.py
│
├── repair/
│   └── repair_agent.py
│
├── verification/
│   └── verifier.py
│
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   ├── App.css
│   │   └── index.css
│   ├── package.json
│   └── vite.config.js
│
├── samples/
│   ├── sample_01_command_injection.py
│   ├── sample_02_hardcoded_secrets.py
│   ├── sample_03_deserialization.py
│   ├── sample_04_weak_crypto_random.py
│   ├── sample_05_sql_injection.py
│   ├── sample_06_tempfiles_urls.py
│   ├── sample_07_eval_exec.py
│   ├── sample_08_mixed_misc.py
│   ├── sample_09_inventory.py
│   └── sample_10_command_secret.py
│
├── tests/
│   └── test_pipeline.py
│
├── evaluation/
│
├── reports/
│   ├── evaluation_baseline-v1_20261101_113248.json
│   ├── evaluation_optimized-rootcause-v2_20261101_110952.json
│   └── verification_report_final.md
│
├── requirements.txt
└── README.md
```

---

## ⚙️ Installation and Setup

### Prerequisites

- Python installed
- Node.js and npm installed
- Git installed
- A Groq API key

### 1. Clone the repository

```bash
git clone https://github.com/nandithaa1128-bit/SecureCodeAgent.git
cd SecureCodeAgent
```

### 2. Set up the Python backend

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Windows:

```cmd
.venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

### 3. Configure the Groq API key

Create a `.env` file in the project root.

Add:

```env
GROQ_API_KEY=your_groq_api_key
```

Replace the placeholder with your own Groq API key.

**Important:** Never upload your `.env` file or expose your API key on GitHub.

### 4. Start the backend

From the project root:

```bash
uvicorn backend.main:app --reload
```

Backend API:

```text
http://127.0.0.1:8000
```

Interactive API documentation:

```text
http://127.0.0.1:8000/docs
```

### 5. Set up the frontend

Open a second terminal:

```bash
cd frontend
npm install
```

Start the React application:

```bash
npm run dev
```

Open the local URL displayed by Vite, usually:

```text
http://localhost:5173
```

Keep both the backend and frontend terminals running while using the application.

---

## 📊 Prompt Optimization Results

The project evaluated two prompt strategies using the same ten Python samples and the same LLM.

| Evaluation Metric | Baseline v1 | Optimized Root-Cause v2 |
|---|---:|---:|
| First-attempt verification | 70% (7/10) | 90% (9/10) |
| Final verification within two attempts | 10/10 | 10/10 |
| Baseline findings resolved finally | 36/36 | 36/36 |
| New findings in final patches | 0 | 0 |
| Syntax-valid rate | 100% | 100% |
| Aggregate generation latency | 44.31 s | 114.53 s |
| Tokens | 25,977 | 35,234 |

### Key observations

- Optimized root-cause prompting improved first-attempt verification by 20 percentage points.
- Both strategies achieved final verification on all ten samples within two attempts.
- All 36 baseline findings were resolved in the final patches.
- No new findings were recorded in the final patches.
- The optimized strategy used more generation time and tokens.

**Evaluation note:** Functional tests were skipped for all ten samples in both aggregate prompt evaluations. These results should not be interpreted as proof of complete runtime correctness or security.

---

## 🛡️ Security Considerations and Limitations

- The current implementation focuses on Python source files.
- Bandit detects known security patterns; it cannot identify every possible vulnerability.
- AI-generated patches are candidate fixes and require independent verification.
- AST parsing verifies syntax, not runtime behavior.
- Functional tests are optional and depend on a supplied test file.
- A successful syntax and Bandit comparison does not prove that code is completely secure.
- Arbitrary generated code and tests should not be executed without a properly isolated sandbox.

**Design principle:** AI proposes → Automated checks evaluate → Human reviews and approves.

---

## 🔮 Future Enhancements

- Secure isolated sandbox for executing generated code and tests.
- Expanded vulnerability detection and security analysis.
- Support for additional programming languages.
- More extensive evaluation datasets.
- CI/CD integration.
- Human approval workflow and detailed cost monitoring.
- Publicly hosted demonstration environment.

---

## 👥 Project Team

| Member | Name |
|---|---|
| Member 1 | Nanditha A (AM100) |
| Member 2 | Nidhi (AM102) |
| Member 3 | Niharika Mirle (AM105) |
| Member 4 | Kushal Phani Balaji (AM081) |

### Member 4 Contributions

- Frontend and backend integration.
- React interface development.
- FastAPI workflow integration.
- Groq API integration.
- Repair retry and verification workflow.
- Prompt engineering and optimization evaluation.
- GitHub integration and project updates.

---

## 📁 Evaluation Reports

The repository includes:

- Baseline prompt evaluation report.
- Optimized root-cause prompt evaluation report.
- Final verification report.

These reports provide additional details about the experiments and verification results.

---

