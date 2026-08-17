# AI Phishing Link Detector - Commands

This file contains the main commands to set up, run, test, and push the project.

## 1. Open The Project Folder

```powershell
cd "C:\Users\User\Downloads\AI_BruteForce_Detector (2)\AI_BruteForce_Detector"
```

## 2. Create Virtual Environment

```powershell
python -m venv venv
```

## 3. Activate Virtual Environment

```powershell
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
```

## 4. Install Requirements

```powershell
pip install --upgrade pip
pip install -r requirements.txt
```

## 5. Create Environment File

```powershell
copy .env.example .env
```

Then open `.env` and add your own API keys.

Important: never upload `.env` to GitHub. It is already ignored by `.gitignore`.

## 6. Run The Project On Localhost

```powershell
python run.py
```

Open this URL in the browser:

```text
http://127.0.0.1:8000
```

## 7. Run With Uvicorn Directly

```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

## 8. Test Phishing Link Detection API

Run this while the server is open:

```powershell
Invoke-RestMethod `
  -Uri "http://127.0.0.1:8000/api/security/phishing-link" `
  -Method Post `
  -ContentType "application/json" `
  -Body '{"url":"https://paypal-login-security.com/session"}'
```

Expected output includes:

```text
verdict
risk_score
reasons
recommendations
small_model
```

## 9. Test A Safe Link

```powershell
Invoke-RestMethod `
  -Uri "http://127.0.0.1:8000/api/security/phishing-link" `
  -Method Post `
  -ContentType "application/json" `
  -Body '{"url":"https://example.com/docs"}'
```

## 10. Run Unit Tests

```powershell
python -m pytest tests/ -q
```

## 11. Run Tool Test Script

```powershell
python scripts/test_all_tools.py
```

## 12. Git Status

```powershell
git status
```

## 13. Add Files To Git

```powershell
git add .
```

## 14. Commit Changes

```powershell
git commit -m "Update AI phishing link detector project"
```

## 15. Push To GitHub

```powershell
git push origin main
```

Do not put your GitHub token inside files or commit messages.

## 16. Pull Latest Code

```powershell
git pull origin main
```

## 17. Project Presentation File

Correct presentation file:

```text
C:\Users\User\OneDrive\Documents\ChatGPT\AI_Phishing_Link_Detector_Major_Project_Presentation.pptx
```

Updated old-copy path:

```text
C:\Users\User\OneDrive\Documents\ChatGPT\AI_BruteForce_Detector\AI_BruteForce_Detector_Major_Project_Presentation.pptx
```

## 18. Main Frameworks Used

- FastAPI for backend API
- Uvicorn for running the server
- HTML, CSS, and JavaScript for frontend
- scikit-learn for the small phishing URL model
- pytest for testing

## 19. How Phishing Detection Works

```text
User URL
   |
   v
URL normalization
   |
   v
Feature extraction
   |
   v
Rule-based checks + tiny ML model + safe live inspection
   |
   v
Risk score and verdict
   |
   v
Explanation for the user
```

## 20. Tiny Model Details

- Model name: `tiny-url-logreg-v1`
- Method: supervised learning
- Algorithm: logistic regression
- Features: URL length, host length, dots, hyphens, digits, suspicious words, risky TLD, shortener flag, entropy, query count, and related URL signals
- Output: phishing probability

