
import React, { useState } from "react";
import ReactDOM from "react-dom/client";
import "./style.css";

const API = "http://127.0.0.1:5000/api";


function App() {

    // =========================================================
    // ACTIVE ANALYZER
    // =========================================================

    const [activeAnalyzer, setActiveAnalyzer] = useState("url");


    // =========================================================
    // URL ANALYZER STATE
    // =========================================================

    const [url, setUrl] = useState("");
    const [urlResult, setUrlResult] = useState(null);
    const [urlLoading, setUrlLoading] = useState(false);
    const [urlError, setUrlError] = useState("");


    // =========================================================
    // EMAIL ANALYZER STATE
    // =========================================================

    const [sender, setSender] = useState("");
    const [subject, setSubject] = useState("");
    const [body, setBody] = useState("");

    const [emailResult, setEmailResult] = useState(null);
    const [emailLoading, setEmailLoading] = useState(false);
    const [emailError, setEmailError] = useState("");


    // =========================================================
    // URL ANALYZER
    // =========================================================

    async function analyzeURL() {

        if (!url.trim()) {
            setUrlError("Please enter a URL.");
            return;
        }

        setUrlLoading(true);
        setUrlError("");
        setUrlResult(null);

        try {

            const response = await fetch(`${API}/analyze/url`, {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    url: url.trim()
                })
            });


            const data = await response.json();


            if (!response.ok) {

                throw new Error(
                    data.error || "URL analysis failed."
                );

            }


            setUrlResult(data);

        } catch (error) {

            console.error("URL Analyzer Error:", error);

            setUrlError(
                error.message ||
                "Unable to connect to the PhishGuard backend."
            );

        } finally {

            setUrlLoading(false);

        }
    }


    // =========================================================
    // EMAIL ANALYZER
    // =========================================================

    async function analyzeEmail() {

        if (
            !sender.trim() &&
            !subject.trim() &&
            !body.trim()
        ) {

            setEmailError(
                "Please enter some email information."
            );

            return;
        }


        setEmailLoading(true);
        setEmailError("");
        setEmailResult(null);


        try {

            const response = await fetch(
                `${API}/analyze/email`,
                {
                    method: "POST",

                    headers: {
                        "Content-Type": "application/json"
                    },

                    body: JSON.stringify({
                        sender: sender.trim(),
                        subject: subject.trim(),
                        body: body.trim()
                    })
                }
            );


            const data = await response.json();


            if (!response.ok) {

                throw new Error(
                    data.error ||
                    "Email analysis failed."
                );

            }


            setEmailResult(data);

        } catch (error) {

            console.error(
                "Email Analyzer Error:",
                error
            );

            setEmailError(
                error.message ||
                "Unable to connect to the PhishGuard backend."
            );

        } finally {

            setEmailLoading(false);

        }
    }


    // =========================================================
    // RISK CLASS
    // =========================================================

    function getRiskClass(classification) {

        if (!classification) {
            return "safe";
        }

        const value =
            classification.toUpperCase();


        if (value.includes("HIGH")) {
            return "danger";
        }


        if (value.includes("SUSPICIOUS")) {
            return "warning";
        }


        if (value.includes("LOW")) {
            return "low";
        }


        return "safe";
    }


    // =========================================================
    // RISK ICON
    // =========================================================

    function getRiskIcon(classification) {

        const value =
            (classification || "").toUpperCase();


        if (value.includes("HIGH")) {
            return "🚨";
        }


        if (value.includes("SUSPICIOUS")) {
            return "⚠️";
        }


        if (value.includes("LOW")) {
            return "🟡";
        }


        return "✅";
    }


    // =========================================================
    // URL RESULT
    // =========================================================

    function URLResult({ result }) {

        if (!result || !result.risk) {
            return null;
        }


        const risk = result.risk;


        const threatIntel =
            result.threat_intelligence?.virustotal;


        return (

            <div className="pg-result-card">


                {/* RESULT HEADER */}

                <div className="pg-result-header">

                    <div>

                        <span className="pg-result-label">
                            URL ANALYSIS RESULT
                        </span>


                        <h2
                            className={`pg-result-title ${getRiskClass(
                                risk.classification
                            )}`}
                        >

                            {getRiskIcon(
                                risk.classification
                            )}{" "}

                            {risk.classification}

                        </h2>

                    </div>


                    <div className="pg-score-circle">

                        <strong>
                            {risk.score}
                        </strong>

                        <span>
                            /100
                        </span>

                    </div>

                </div>


                {/* URL */}

                <div className="pg-url-display">

                    <span>
                        Scanned URL
                    </span>

                    <p>
                        {result.url || url}
                    </p>

                </div>


                {/* RECOMMENDATION */}

                <div className="pg-recommendation">

                    <strong>
                        Recommendation
                    </strong>

                    <p>
                        {risk.recommendation}
                    </p>

                </div>


                {/* INDICATORS */}

                <div className="pg-result-section">

                    <h3>
                        Security Indicators
                    </h3>


                    {risk.indicators &&
                    risk.indicators.length > 0 ? (

                        <div className="pg-indicator-list">

                            {risk.indicators.map(
                                (indicator, index) => (

                                    <div
                                        className="pg-result-indicator"
                                        key={index}
                                    >

                                        <div className="pg-indicator-left">

                                            <span className="pg-indicator-icon">
                                                ⚠️
                                            </span>


                                            <div>

                                                <strong>
                                                    {indicator.name}
                                                </strong>

                                                <p>
                                                    {indicator.description}
                                                </p>

                                            </div>

                                        </div>


                                        <span className="pg-indicator-score">

                                            +{indicator.score}

                                        </span>

                                    </div>

                                )
                            )}

                        </div>

                    ) : (

                        <div className="pg-no-indicators">

                            ✅ No suspicious indicators detected.

                        </div>

                    )}

                </div>


                {/* VIRUSTOTAL */}

                {threatIntel && (

                    <div className="pg-threat-intelligence">

                        <div className="pg-ti-header">

                            <span className="pg-ti-icon">
                                🧠
                            </span>

                            <strong>
                                Threat Intelligence
                            </strong>

                        </div>


                        {threatIntel.available ? (

                            <>

                                <div className="pg-vt-status">

                                    <span>
                                        VirusTotal
                                    </span>


                                    <strong
                                        className={
                                            threatIntel.malicious > 0
                                                ? "pg-vt-danger"
                                                : "pg-vt-safe"
                                        }
                                    >

                                        {threatIntel.malicious > 0
                                            ? "⚠️ Threat Detected"
                                            : "✅ No Malicious Detection"}

                                    </strong>

                                </div>


                                <div className="pg-vt-grid">

                                    <div>

                                        <small>
                                            Malicious
                                        </small>

                                        <strong>
                                            {threatIntel.malicious ?? 0}
                                        </strong>

                                    </div>


                                    <div>

                                        <small>
                                            Suspicious
                                        </small>

                                        <strong>
                                            {threatIntel.suspicious ?? 0}
                                        </strong>

                                    </div>


                                    <div>

                                        <small>
                                            Harmless
                                        </small>

                                        <strong>
                                            {threatIntel.harmless ?? 0}
                                        </strong>

                                    </div>


                                    <div>

                                        <small>
                                            Undetected
                                        </small>

                                        <strong>
                                            {threatIntel.undetected ?? 0}
                                        </strong>

                                    </div>

                                </div>

                            </>

                        ) : (

                            <p className="pg-ti-unavailable">

                                Threat intelligence information
                                is currently unavailable.

                            </p>

                        )}

                    </div>

                )}

            </div>

        );

    }


    // =========================================================
    // EMAIL RESULT
    // =========================================================

    function EmailResult({ result }) {

        if (!result || !result.risk) {
            return null;
        }


        const risk = result.risk;


        return (

            <div className="pg-result-card">


                {/* RESULT HEADER */}

                <div className="pg-result-header">

                    <div>

                        <span className="pg-result-label">
                            EMAIL ANALYSIS RESULT
                        </span>


                        <h2
                            className={`pg-result-title ${getRiskClass(
                                risk.classification
                            )}`}
                        >

                            {getRiskIcon(
                                risk.classification
                            )}{" "}

                            {risk.classification}

                        </h2>

                    </div>


                    <div className="pg-score-circle">

                        <strong>
                            {risk.score}
                        </strong>

                        <span>
                            /100
                        </span>

                    </div>

                </div>


                {/* EMAIL SUMMARY */}

                <div className="pg-email-summary">

                    <div>

                        <span>
                            Sender
                        </span>

                        <strong>
                            {result.email?.sender || sender}
                        </strong>

                    </div>


                    <div>

                        <span>
                            Subject
                        </span>

                        <strong>
                            {result.email?.subject || subject}
                        </strong>

                    </div>

                </div>


                {/* RECOMMENDATION */}

                <div className="pg-recommendation">

                    <strong>
                        Recommendation
                    </strong>

                    <p>
                        {risk.recommendation}
                    </p>

                </div>


                {/* EMAIL INDICATORS */}

                <div className="pg-result-section">

                    <h3>
                        Detected Indicators
                    </h3>


                    {risk.indicators &&
                    risk.indicators.length > 0 ? (

                        <div className="pg-indicator-list">

                            {risk.indicators.map(
                                (indicator, index) => (

                                    <div
                                        className="pg-result-indicator"
                                        key={index}
                                    >

                                        <div className="pg-indicator-left">

                                            <span className="pg-indicator-icon">
                                                ⚠️
                                            </span>


                                            <div>

                                                <strong>
                                                    {indicator.name}
                                                </strong>

                                                <p>
                                                    {indicator.description}
                                                </p>

                                            </div>

                                        </div>


                                        <span className="pg-indicator-score">

                                            +{indicator.score}

                                        </span>

                                    </div>

                                )
                            )}

                        </div>

                    ) : (

                        <div className="pg-no-indicators">

                            ✅ No suspicious indicators detected.

                        </div>

                    )}

                </div>


                {/* =================================================
                    URLS FOUND INSIDE EMAIL
                ================================================= */}

                {result.links &&
                 result.links.length > 0 && (

                    <div className="pg-result-section">

                        <h3>
                            🔗 Links Found in Email
                        </h3>


                        <div className="pg-email-links">

                            {result.links.map(
                                (link, index) => {

                                    const emailUrl =
                                        link.url;

                                    const analysis =
                                        link.analysis;

                                    const urlRisk =
                                        analysis?.risk;


                                    return (

                                        <div
                                            key={index}
                                            className="pg-email-link"
                                        >


                                            {/* URL */}

                                            <div className="pg-email-link-url">

                                                🔗{" "}

                                                {emailUrl}

                                            </div>


                                            {/* URL ANALYSIS */}

                                            {urlRisk && (

                                                <div className="pg-email-url-analysis">


                                                    {/* STATUS */}

                                                    <div className="pg-email-url-status">

                                                        <strong
                                                            className={
                                                                getRiskClass(
                                                                    urlRisk.classification
                                                                )
                                                            }
                                                        >

                                                            {getRiskIcon(
                                                                urlRisk.classification
                                                            )}{" "}

                                                            {urlRisk.classification}

                                                        </strong>


                                                        <span>

                                                            {urlRisk.score}
                                                            /100

                                                        </span>

                                                    </div>


                                                    {/* RECOMMENDATION */}

                                                    <p>

                                                        {urlRisk.recommendation}

                                                    </p>


                                                    {/* URL INDICATORS */}

                                                    {urlRisk.indicators &&
                                                     urlRisk.indicators.length > 0 && (

                                                        <div className="pg-email-url-indicators">

                                                            {urlRisk.indicators.map(
                                                                (
                                                                    indicator,
                                                                    indicatorIndex
                                                                ) => (

                                                                    <div
                                                                        key={
                                                                            indicatorIndex
                                                                        }
                                                                        className="pg-email-url-indicator"
                                                                    >

                                                                        <span>

                                                                            ⚠️{" "}

                                                                            {
                                                                                indicator.name
                                                                            }

                                                                        </span>


                                                                        <strong>

                                                                            +{
                                                                                indicator.score
                                                                            }

                                                                        </strong>

                                                                    </div>

                                                                )
                                                            )}

                                                        </div>

                                                    )}

                                                </div>

                                            )}


                                            {/* URL ANALYSIS ERROR */}

                                            {analysis?.error && (

                                                <div className="pg-error">

                                                    ❌ URL analysis failed:

                                                    {" "}

                                                    {analysis.error}

                                                </div>

                                            )}

                                        </div>

                                    );

                                }
                            )}

                        </div>

                    </div>

                )}


                {/* NO URL */}

                {(!result.links ||
                  result.links.length === 0) && (

                    <div className="pg-result-section">

                        <h3>
                            🔗 Links
                        </h3>

                        <div className="pg-no-indicators">

                            No HTTP/HTTPS links were found
                            in this email.

                        </div>

                    </div>

                )}

            </div>

        );

    }


    // =========================================================
    // MAIN UI
    // =========================================================

    return (

        <div className="pg-page">


            {/* =================================================
                HEADER
            ================================================= */}

            <header className="pg-header">

                <div className="pg-brand">

                    <div className="pg-brand-icon">
                        🛡️
                    </div>


                    <div className="pg-brand-text">

                        <h1>
                            PhishGuard
                        </h1>

                        <p>
                            AI-powered phishing protection
                        </p>

                    </div>

                </div>


                <div className="pg-protection-status">

                    <span className="pg-status-dot"></span>

                    Protection Active

                </div>

            </header>


            {/* =================================================
                HERO
            ================================================= */}

            <section className="pg-hero">

                <div className="pg-hero-icon">
                    🛡️
                </div>


                <div>

                    <h2>
                        Phishing Detection Center
                    </h2>

                    <p>
                        Analyze websites and emails for
                        phishing threats before you interact
                        with them.
                    </p>

                </div>

            </section>


            {/* =================================================
                TABS
            ================================================= */}

            <div className="pg-tabs">

                <button
                    className={
                        activeAnalyzer === "url"
                            ? "pg-tab active"
                            : "pg-tab"
                    }
                    onClick={() =>
                        setActiveAnalyzer("url")
                    }
                >

                    🔗

                    <span>
                        URL Analyzer
                    </span>

                </button>


                <button
                    className={
                        activeAnalyzer === "email"
                            ? "pg-tab active"
                            : "pg-tab"
                    }
                    onClick={() =>
                        setActiveAnalyzer("email")
                    }
                >

                    ✉️

                    <span>
                        Email Analyzer
                    </span>

                </button>

            </div>


            {/* =================================================
                URL ANALYZER PAGE
            ================================================= */}

            {activeAnalyzer === "url" && (

                <main>

                    <div className="pg-card">

                        <div className="pg-section-header">

                            <div>

                                <h3>
                                    Analyze a Website URL
                                </h3>

                                <p>
                                    Enter a website URL to check
                                    for phishing indicators and
                                    threat intelligence signals.
                                </p>

                            </div>


                            <div className="pg-card-icon">
                                🔗
                            </div>

                        </div>


                        <div className="pg-form">

                            <div className="pg-form-group">

                                <label>
                                    Website URL
                                </label>


                                <input
                                    className="pg-input"
                                    type="url"
                                    value={url}
                                    onChange={(e) =>
                                        setUrl(e.target.value)
                                    }
                                    onKeyDown={(e) => {

                                        if (e.key === "Enter") {
                                            analyzeURL();
                                        }

                                    }}
                                    placeholder="https://example.com"
                                />

                            </div>


                            {urlError && (

                                <div className="pg-error">

                                    ❌ {urlError}

                                </div>

                            )}


                            <button
                                className="pg-analyze-button"
                                onClick={analyzeURL}
                                disabled={urlLoading}
                            >

                                {urlLoading
                                    ? "🔍 Analyzing..."
                                    : "🛡️ Analyze URL"}

                            </button>

                        </div>

                    </div>


                    <URLResult result={urlResult} />

                </main>

            )}


            {/* =================================================
                EMAIL ANALYZER PAGE
            ================================================= */}

            {activeAnalyzer === "email" && (

                <main>

                    <div className="pg-card">

                        <div className="pg-section-header">

                            <div>

                                <h3>
                                    Analyze an Email
                                </h3>

                                <p>
                                    Enter the sender, subject and
                                    email body to detect phishing
                                    patterns and suspicious links.
                                </p>

                            </div>


                            <div className="pg-card-icon">
                                ✉️
                            </div>

                        </div>


                        <div className="pg-form">


                            {/* SENDER */}

                            <div className="pg-form-group">

                                <label>
                                    Sender Email
                                </label>


                                <input
                                    className="pg-input"
                                    type="email"
                                    value={sender}
                                    onChange={(e) =>
                                        setSender(e.target.value)
                                    }
                                    placeholder="security@example.com"
                                />

                            </div>


                            {/* SUBJECT */}

                            <div className="pg-form-group">

                                <label>
                                    Subject
                                </label>


                                <input
                                    className="pg-input"
                                    type="text"
                                    value={subject}
                                    onChange={(e) =>
                                        setSubject(e.target.value)
                                    }
                                    placeholder="Urgent: Verify your account"
                                />

                            </div>


                            {/* BODY */}

                            <div className="pg-form-group">

                                <label>
                                    Email Body
                                </label>


                                <textarea
                                    className="pg-textarea"
                                    value={body}
                                    onChange={(e) =>
                                        setBody(e.target.value)
                                    }
                                    placeholder="Paste the email content here..."
                                    rows="10"
                                />

                            </div>


                            {/* ERROR */}

                            {emailError && (

                                <div className="pg-error">

                                    ❌ {emailError}

                                </div>

                            )}


                            {/* BUTTON */}

                            <button
                                className="pg-analyze-button"
                                onClick={analyzeEmail}
                                disabled={emailLoading}
                            >

                                {emailLoading
                                    ? "🔍 Analyzing..."
                                    : "🛡️ Analyze Email"}

                            </button>

                        </div>

                    </div>


                    {/* EMAIL RESULT */}

                    <EmailResult
                        result={emailResult}
                    />

                </main>

            )}


            {/* =================================================
                FOOTER
            ================================================= */}

            <footer className="pg-footer">

                PhishGuard • Local phishing protection

            </footer>

        </div>

    );
}


// =============================================================
// START REACT
// =============================================================

ReactDOM.createRoot(
    document.getElementById("root")
).render(

    <React.StrictMode>

        <App />

    </React.StrictMode>

);

