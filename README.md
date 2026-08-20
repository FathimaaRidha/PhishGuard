# PhishGuard

A cybersecurity phishing-detection prototype with a React dashboard, Flask API, explainable URL risk engine, scan history in the browser session, and a Chrome Manifest V3 extension.

## Run backend (Windows)
```powershell
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python run.py
```
API: http://127.0.0.1:5000/api/health

## Run frontend
Install Node.js first, then:
```powershell
cd frontend
npm install
npm run dev
```
Open the Vite URL shown in the terminal, normally http://localhost:5173.

## Browser extension
1. Start the backend.
2. Open Chrome -> chrome://extensions
3. Enable Developer mode.
4. Load unpacked -> select the `extension` folder.
5. Open a webpage, click the PhishGuard extension, and scan the current URL.

## Current detection signals
IP host, @ symbol, URL length, subdomains, Punycode, encoded characters, unusual ports, HTTP, URL shorteners, suspicious keywords, brand mentions and hostname hyphens.

This is a defensive prototype. It does not automatically fetch arbitrary URLs, which avoids turning the scanner backend into an SSRF risk.
