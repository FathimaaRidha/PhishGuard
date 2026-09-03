console.log(
    "================================="
);

console.log(
    "PHISHGUARD CONTENT SCRIPT STARTED"
);

console.log(
    "Current URL:",
    window.location.href
);

console.log(
    "================================="
);



// --------------------------------------------------
// Load CSS
// --------------------------------------------------

const style = document.createElement("link");

style.rel = "stylesheet";

style.href =
    chrome.runtime.getURL("warning.css");

(document.head ||
    document.documentElement
).appendChild(style);



// --------------------------------------------------
// Popup reference
// --------------------------------------------------

let overlay = null;



// --------------------------------------------------
// Prevent duplicate popup for same URL
// --------------------------------------------------

let lastPopupURL = null;



// --------------------------------------------------
// Listen for result from background service worker
// --------------------------------------------------

chrome.runtime.onMessage.addListener(
    (message) => {

        if (
            message.type !==
            "PHISHGUARD_RESULT"
        ) {

            return;
        }


        console.log(
            "================================="
        );

        console.log(
            "PhishGuard result received"
        );

        console.log(
            message.result
        );

        console.log(
            "================================="
        );


        const result =
            message.result;


        if (!result) {
            return;
        }


        // Prevent duplicate popup

        if (
            lastPopupURL ===
            result.url
        ) {

            console.log(
                "Popup already shown for:",
                result.url
            );

            return;
        }


        lastPopupURL =
            result.url;


        showPhishGuardPopup(result);

    }
);



// --------------------------------------------------
// Tell background that content script is ready
// --------------------------------------------------

chrome.runtime.sendMessage({

    type: "PHISHGUARD_READY"

});



// --------------------------------------------------
// Show PhishGuard popup
// --------------------------------------------------

function showPhishGuardPopup(result) {

    // Remove old popup

    if (overlay) {

        overlay.remove();

        overlay = null;

    }


    const score =
        result.risk?.score ?? 0;


    const classification =
        result.risk?.classification ??
        "UNKNOWN";


    const recommendation =
        result.risk?.recommendation ??
        "Proceed with caution.";


    const indicators =
        result.risk?.indicators || [];


    // --------------------------------------------------
    // Determine safe / suspicious
    // --------------------------------------------------

    const isSafe =
        classification === "LIKELY SAFE" ||
        score < 30;



    // --------------------------------------------------
    // Create overlay
    // --------------------------------------------------

    overlay =
        document.createElement("div");

    overlay.id =
        "phishguard-overlay";



    const popup =
        document.createElement("div");

    popup.id =
        "phishguard-popup";



    // --------------------------------------------------
    // SAFE WEBSITE
    // --------------------------------------------------

    if (isSafe) {

        popup.innerHTML = `

            <div class="pg-header">

                <div class="pg-logo">
                    🛡️
                </div>

                <div>

                    <div class="pg-title">
                        PhishGuard
                    </div>

                    <div class="pg-subtitle">
                        Browser Protection
                    </div>

                </div>

            </div>


            <div class="pg-status pg-safe">

                ✅ LIKELY SAFE

            </div>


            <div class="pg-score">

                <strong>
                    ${score}
                </strong>

                <span>
                    /100
                </span>

            </div>


            <p class="pg-message">

                PhishGuard did not detect
                strong phishing indicators
                on this website.

            </p>


            <div class="pg-recommendation pg-safe-box">

                ${escapeHTML(recommendation)}

            </div>


            <div class="pg-url">

                ${escapeHTML(result.url)}

            </div>


            <button
                id="pg-continue"
                class="pg-button pg-safe-button"
            >

                Continue to Website

            </button>


            <div class="pg-footer">

                PhishGuard • Local phishing protection

            </div>

        `;

    }



    // --------------------------------------------------
    // SUSPICIOUS WEBSITE
    // --------------------------------------------------

    else {

        let indicatorsHTML = "";


        indicators.forEach(
            (indicator) => {

                indicatorsHTML += `

                    <div class="pg-indicator">

                        <div class="pg-indicator-icon">
                            ⚠️
                        </div>


                        <div class="pg-indicator-content">

                            <strong>
                                ${escapeHTML(
                                    indicator.name
                                )}
                            </strong>


                            <p>
                                ${escapeHTML(
                                    indicator.description
                                )}
                            </p>

                        </div>


                        <div class="pg-indicator-score">

                            +${indicator.score}

                        </div>

                    </div>

                `;

            }
        );



        popup.innerHTML = `

            <div class="pg-header">

                <div class="pg-logo">
                    🛡️
                </div>


                <div>

                    <div class="pg-title">
                        PhishGuard
                    </div>


                    <div class="pg-subtitle">
                        Browser Protection
                    </div>

                </div>

            </div>


            <div class="pg-status pg-danger">

                ⚠️ ${escapeHTML(
                    classification
                )}

            </div>


            <div class="pg-score">

                <strong>
                    ${score}
                </strong>

                <span>
                    /100
                </span>

            </div>


            <p class="pg-message">

                PhishGuard detected
                potentially suspicious
                signals on this website.

            </p>


            <div class="pg-recommendation">

                ${escapeHTML(
                    recommendation
                )}

            </div>


            <div class="pg-indicators">

                ${indicatorsHTML}

            </div>


            <div class="pg-buttons">

                <button
                    id="pg-go-back"
                    class="pg-button pg-back"
                >

                    ← Go Back

                </button>


                <button
                    id="pg-continue"
                    class="pg-button pg-continue"
                >

                    Continue Anyway

                </button>

            </div>


            <div class="pg-footer">

                PhishGuard • Local phishing protection

            </div>

        `;

    }



    // --------------------------------------------------
    // Add popup to page
    // --------------------------------------------------

    overlay.appendChild(
        popup
    );


    document.documentElement.appendChild(
        overlay
    );



    // --------------------------------------------------
    // Go Back
    // --------------------------------------------------

    const backButton =
        document.getElementById(
            "pg-go-back"
        );


    if (backButton) {

        backButton.addEventListener(
            "click",
            () => {

                window.history.back();

            }
        );

    }



    // --------------------------------------------------
    // Continue
    // --------------------------------------------------

    const continueButton =
        document.getElementById(
            "pg-continue"
        );


    if (continueButton) {

        continueButton.addEventListener(
            "click",
            () => {

                if (overlay) {

                    overlay.remove();

                    overlay = null;

                }

            }
        );

    }

}



// --------------------------------------------------
// HTML escaping
// --------------------------------------------------

function escapeHTML(value) {

    const div =
        document.createElement("div");

    div.textContent =
        String(value);

    return div.innerHTML;

}