# AI Phishing Link Detector - Commands

This file contains the main commands to set up, run, test, and push the project.

## 1. Open The Project Folder

```powershell
cd "C:\Users\User\Downloads\AI_BruteForce_Detector (2)\AI_BruteForce_Detector"
```

## 2. Install Requirements One Time

```powershell
pip install -r requirements.txt
```

Run this only the first time, or when dependencies change.

## 3. Create Environment File One Time

```powershell
copy .env.example .env
```

Then open `.env` and add your own API keys.

Important: never upload `.env` to GitHub. It is already ignored by `.gitignore`.

## 4. Run The Project On Localhost

```powershell
python run.py
```

The project should load on:

```text
http://127.0.0.1:8000
```

## 5. Normal Daily Run Command

```powershell
python run.py
```

## 6. If `pip` Uses The Wrong Python

```powershell
python -m pip install -r requirements.txt
```

## 7. Optional Virtual Environment Commands

You do not need this for the normal project run. Use it only if your teacher or system requires an isolated environment.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
python run.py
```

## 8. Run With Uvicorn Directly

```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

## 9. Test Phishing Link Detection API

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

## 10. Test A Safe Link

```powershell
Invoke-RestMethod `
  -Uri "http://127.0.0.1:8000/api/security/phishing-link" `
  -Method Post `
  -ContentType "application/json" `
  -Body '{"url":"https://example.com/docs"}'
```

## 11. Run Unit Tests

```powershell
python -m pytest tests/ -q
```

## 12. Run Tool Test Script

```powershell
python scripts/test_all_tools.py
```

## 13. Git Status

```powershell
git status
```

## 14. Add Files To Git

```powershell
git add .
```

## 15. Commit Changes

```powershell
git commit -m "Update AI phishing link detector project"
```

## 16. Push To GitHub

```powershell
git push origin main
```

Do not put your GitHub token inside files or commit messages.

## 17. Pull Latest Code

```powershell
git pull origin main
```

## 18. Project Presentation File

Correct presentation file:

```text
C:\Users\User\OneDrive\Documents\ChatGPT\AI_Phishing_Link_Detector_Major_Project_Presentation.pptx
```

Updated old-copy path:

```text
C:\Users\User\OneDrive\Documents\ChatGPT\AI_BruteForce_Detector\AI_BruteForce_Detector_Major_Project_Presentation.pptx
```

## 19. Main Frameworks Used

- FastAPI for backend API
- Uvicorn for running the server
- HTML, CSS, and JavaScript for frontend
- scikit-learn for the small phishing URL model
- pytest for testing

## 20. How Phishing Detection Works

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

## 21. Tiny Model Details

- Model name: `tiny-url-logreg-v1`
- Method: supervised learning
- Algorithm: logistic regression
- Features: URL length, host length, dots, hyphens, digits, suspicious words, risky TLD, shortener flag, entropy, query count, and related URL signals
- Output: phishing probability
