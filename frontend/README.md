# PhishGuard Frontend

This frontend is the working UI layer for the PhishGuard phishing detection application.

## Run

```bash
npm install
npm run dev
```

The app defaults to `http://127.0.0.1:5000/api` for the Flask API. To use another API URL, create `.env`:

```env
VITE_API_URL=https://your-api.example/api
```

## Current working behavior

- Dashboard statistics are calculated from real local scan history.
- URL, Email and SMS analyzers call the existing Flask API.
- Results are stored locally in the browser after successful scans.
- History can be opened, filtered and deleted.
- Saved scans can be opened and deleted.
- Reports are generated from actual scan results.
- Threat Intelligence is displayed from the returned backend data when available.
- Security Assistant explains the current scan using its returned score and indicators.
- Dark/light mode changes the full interface using theme variables.
- Browser protection and notification preferences are stored locally.
- No login is required for scanning. Real account authentication is intentionally left for the backend phase so the UI does not contain a fake login system.

## Backend endpoints expected

- `POST /api/analyze/url` with `{ "url": "https://example.com" }`
- `POST /api/analyze/email` with `{ "sender": "...", "subject": "...", "body": "..." }`
- `POST /api/analyze/sms` with `{ "message": "..." }`
