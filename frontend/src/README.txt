PhishGuard UI fix

Replace your frontend/src/main.jsx with main.jsx from this folder and place styles.css beside it.
main.jsx imports ./styles.css.

This version specifically fixes the requested dashboard layout:
- Risk Overview is compact and statistics-only.
- Risk Overview contains only the two-line graph, circular points, subtle grid, legend and statistics.
- NO Recent Scans, URLs, scan rows, or Recent Actions are rendered inside Risk Overview.
- Recent Scans appears once, as its own compact box beside Risk Overview.
- Recent Actions appears separately below Quick Actions.
- Protection Score uses a proper centered circular ring.
- Result score has the score centered with /100 directly underneath inside the circle.
- Real API scan calls and local scan history are retained.
- AI Assistant remains conversational and uses the existing /api/assistant endpoint.
