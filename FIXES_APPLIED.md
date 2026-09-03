# PhishGuard targeted fixes

This build is based on the uploaded PhishGuard-complete project. The existing UI, routes,
analyzers, CSS, package configuration, and project structure were preserved.

## Fixed

1. Security Assistant
   - Fixed the API contract: `/api/assistant` now returns `success: true` on successful Ollama responses.
   - Keeps real conversation history and follow-up context.
   - Uses local Ollama model `llama3.2`.
   - Keeps scan evidence separate and only uses it when relevant.
   - Frontend shows a useful error when Ollama/backend is unavailable.
   - Prevents duplicate current-message submission.

2. Persistent deletion
   - Scan deletion removes the scan from both History and Saved Scans.
   - Deleted IDs are persisted so removed scans cannot reappear after reload.
   - Clear History permanently clears history and saved copies in the local guest store.
   - New scans are persisted immediately.

3. Dashboard statistics
   - Average risk score is the actual arithmetic average of real scan scores.
   - Deleted scans are excluded from dashboard statistics.

4. Risk Overview
   - Existing card/design preserved.
   - Removed the extra subtitle/date labels.
   - Kept statistics/graph only.
   - Smooth Safe and Threats lines with circular points and subtle grid.

5. Recent Actions
   - Remains a separate box below Quick Actions.
   - Uses a compact activity presentation instead of duplicating the Recent Scans rows.

## Run

Backend:
```powershell
cd C:\Users\RIDHA\Downloads\PhishGuard-complete\PhishGuard\backend
.\.venv\Scripts\activate
python run.py
```

Frontend:
```powershell
cd C:\Users\RIDHA\Downloads\PhishGuard-complete\PhishGuard\frontend
npm run dev
```

Ollama should have the `llama3.2` model available:
```powershell
ollama list
```

If the assistant reports that Ollama is unavailable, start Ollama and verify:
```powershell
Invoke-RestMethod http://localhost:11434/api/tags
```
