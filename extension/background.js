const API = "http://127.0.0.1:5000/api";


// Keep track of the last URL scanned for each tab
const lastScanned = new Map();


// --------------------------------------------------
// Analyze URL using Flask backend
// --------------------------------------------------

async function analyzeUrl(url) {

    try {

        console.log("PhishGuard background analyzing:", url);

        const response = await fetch(`${API}/analyze/url`, {
            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                url: url
            })
        });


        if (!response.ok) {

            throw new Error(
                `API returned ${response.status}`
            );

        }


        const result = await response.json();

        console.log(
            "PhishGuard analysis result:",
            result
        );


        return result;


    } catch (error) {

        console.error(
            "PhishGuard API error:",
            error
        );

        return null;
    }
}



// --------------------------------------------------
// Check whether URL can be analyzed
// --------------------------------------------------

function isValidWebsite(url) {

    if (!url) {
        return false;
    }


    if (
        url.startsWith("chrome://") ||
        url.startsWith("chrome-extension://") ||
        url.startsWith("edge://") ||
        url.startsWith("about:") ||
        url.startsWith("devtools://") ||
        url.startsWith("view-source:")
    ) {

        return false;

    }


    return (
        url.startsWith("http://") ||
        url.startsWith("https://")
    );
}



// --------------------------------------------------
// Tab navigation
// --------------------------------------------------

chrome.tabs.onUpdated.addListener(
    async (tabId, changeInfo, tab) => {

        // We only care about the beginning of navigation.
        //
        // This prevents the same page from being
        // analyzed again when loading completes.

        if (changeInfo.status !== "loading") {
            return;
        }


        const url = tab.url;


        if (!isValidWebsite(url)) {
            return;
        }


        // --------------------------------------------------
        // Prevent duplicate scans
        // --------------------------------------------------

        if (lastScanned.get(tabId) === url) {

            console.log(
                "Already scanned:",
                url
            );

            return;
        }


        lastScanned.set(tabId, url);


        console.log(
            "New navigation detected:",
            url
        );


        // --------------------------------------------------
        // Analyze URL
        // --------------------------------------------------

        const result = await analyzeUrl(url);


        if (!result) {
            return;
        }


        // --------------------------------------------------
        // Save result
        // --------------------------------------------------

        await chrome.storage.local.set({

            [`scan_${tabId}`]: {
                url: url,
                result: result
            }

        });


        // --------------------------------------------------
        // Send result to content script
        // --------------------------------------------------

        try {

            await chrome.tabs.sendMessage(
                tabId,
                {
                    type: "PHISHGUARD_RESULT",
                    result: result
                }
            );


            console.log(
                "Result sent to content script"
            );


        } catch (error) {

            console.log(
                "Content script not ready yet. Result stored."
            );

        }

    }
);



// --------------------------------------------------
// Content script says it is ready
// --------------------------------------------------

chrome.runtime.onMessage.addListener(
    async (message, sender, sendResponse) => {

        if (
            message.type !==
            "PHISHGUARD_READY"
        ) {

            return;
        }


        const tabId = sender.tab?.id;


        if (!tabId) {
            return;
        }


        console.log(
            "Content script ready in tab:",
            tabId
        );


        // Get stored result
        const stored =
            await chrome.storage.local.get(
                `scan_${tabId}`
            );


        const data =
            stored[`scan_${tabId}`];


        if (!data) {

            console.log(
                "No stored result for this tab"
            );

            return;
        }


        // Make sure stored result belongs
        // to the current page

        const currentTab =
            await chrome.tabs.get(tabId);


        if (
            currentTab.url !== data.url
        ) {

            console.log(
                "Stored result is for an old URL"
            );

            return;
        }


        // Send result to content script

        try {

            await chrome.tabs.sendMessage(
                tabId,
                {
                    type: "PHISHGUARD_RESULT",
                    result: data.result
                }
            );


            console.log(
                "Stored result sent to content script"
            );


        } catch (error) {

            console.error(
                "Could not send stored result:",
                error
            );

        }

    }
);



// --------------------------------------------------
// Clean up when tab closes
// --------------------------------------------------

chrome.tabs.onRemoved.addListener(
    (tabId) => {

        lastScanned.delete(tabId);

        chrome.storage.local.remove(
            `scan_${tabId}`
        );

    }
);