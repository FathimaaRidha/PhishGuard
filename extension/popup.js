const API = "http://127.0.0.1:5000/api";

const loading = document.getElementById("loading");
const resultBox = document.getElementById("result");
const errorBox = document.getElementById("error");

async function analyzeCurrentTab() {

    loading.style.display = "block";
    resultBox.style.display = "none";
    errorBox.style.display = "none";

    try {

        const tabs = await chrome.tabs.query({
            active: true,
            currentWindow: true
        });

        const tab = tabs[0];

        if (!tab || !tab.url) {
            throw new Error("Unable to detect current website.");
        }

        const url = tab.url;

        // Chrome internal pages cannot be analyzed
        if (
            url.startsWith("chrome://") ||
            url.startsWith("chrome-extension://") ||
            url.startsWith("edge://")
        ) {
            throw new Error("This browser page cannot be analyzed.");
        }

        const response = await fetch(
            API + "/analyze/url",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    url: url
                })
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Analysis failed.");
        }

        displayResult(data);

    } catch (error) {

        loading.style.display = "none";
        errorBox.style.display = "block";
        errorBox.textContent = error.message;

    }
}


function displayResult(data) {

    loading.style.display = "none";
    resultBox.style.display = "block";

    const risk = data.risk;
    const score = risk.score;

    document.getElementById("classification").textContent =
        risk.classification;

    document.getElementById("url").textContent =
        data.url;

    document.getElementById("score").textContent =
        score;

    const statusBox =
        document.getElementById("statusBox");

    const statusIcon =
        document.getElementById("statusIcon");

    statusBox.className = "status-box";

    if (score >= 70) {

        statusIcon.textContent = "🔴";
        statusBox.classList.add("danger");

    } else if (score >= 40) {

        statusIcon.textContent = "⚠️";
        statusBox.classList.add("warning");

    } else {

        statusIcon.textContent = "🟢";

    }


    document.getElementById("meterBar").style.width =
        Math.min(score, 100) + "%";


    const indicators =
        document.getElementById("indicators");

    indicators.innerHTML = "";

    if (!risk.indicators || risk.indicators.length === 0) {

        indicators.innerHTML = `
            <div class="indicator">
                <div>
                    <b>✓ No major threats detected</b>
                    <p>${risk.recommendation}</p>
                </div>
            </div>
        `;

    } else {

        risk.indicators.forEach(item => {

            indicators.innerHTML += `
                <div class="indicator">

                    <div>
                        <b>⚠ ${item.name}</b>
                        <p>${item.description}</p>
                    </div>

                    <strong>+${item.score}</strong>

                </div>
            `;

        });

    }


    const features =
        document.getElementById("features");

    features.innerHTML = "";

    Object.entries(data.features).forEach(
        ([key, value]) => {

            let displayValue;

            if (Array.isArray(value)) {
                displayValue =
                    value.length ? value.join(", ") : "None";
            } else {
                displayValue = String(value);
            }

            features.innerHTML += `
                <div class="feature">

                    <span>
                        ${key.replaceAll("_", " ")}
                    </span>

                    <b>
                        ${displayValue}
                    </b>

                </div>
            `;

        }
    );
}


document
    .getElementById("scanAgain")
    .addEventListener(
        "click",
        analyzeCurrentTab
    );


analyzeCurrentTab();