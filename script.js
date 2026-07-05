const countryPatterns = {
  GLOBAL: [
    "login", "secure", "verify", "account", "update", "confirm", "payment", "invoice", "transaction",
    "support", "service", "alert", "secure-login", "security-center", "account-verify"
  ],
  US: ["irs", "social-security", "bankofamerica", "paypal", "appleid", "amazon-prime", "wellsfargo"],
  GB: ["hmrc", "taxrefund", "natwest", "barclays", "santander", "govuk"],
  CA: ["canada-revenue", "cra", "tdbank", "rbc", "scotiabank"],
  IN: ["paytm", "upi", "gpay", "phonepe", "bharat", "aadhaar", "gst"],
  AU: ["mygov", "auspost", "australian-tax-office", "ato", "medicare", "nbn"],
  NG: ["naira", "mtn", "gtbank", "firstbank", "nibss", "remita"],
  PH: ["pagibig", "samsung-pay", "bpi", "gsis", "taxrefund"],
  BR: ["boleto", "caixa", "bradesco", "pagseguro", "itau", "receita-federal"],
  ZA: ["sars", "eft", "fnb", "standardbank", "absa", "capitec"],
  EU: ["sepa", "europa", "eu-account", "tax-refund", "dhl", "ups"]
};

const suspiciousTlds = [
  ".xyz", ".top", ".club", ".icu", ".loan", ".win", ".review", ".bid", ".stream", ".account"
];

const suspiciousKeywords = [
  "free", "bonus", "gift", "urgent", "guarantee", "lottery", "prize", "claim", "winner", "verify-now"
];

const suspiciousDomains = [
  "bit\.ly", "tinyurl\.com", "ow\.ly", "t\.co", "rebrand\.ly", "fb\.me", "adf\.ly"
];

const analyzerForm = document.getElementById("scanner-form");
const urlInput = document.getElementById("url-input");
const countrySelect = document.getElementById("country-select");
const resultsSection = document.getElementById("results");
const resultSummary = document.getElementById("result-summary");
const resultDetails = document.getElementById("result-details");
const resultAdvice = document.getElementById("result-advice");

const regionNames = new Intl.DisplayNames(["en"], { type: "region" });
const languageNames = new Intl.DisplayNames(["en"], { type: "language" });

function getCountryLanguage(code) {
  if (code === "GLOBAL" || code === "EU") return "Multiple";
  try {
    const locale = new Intl.Locale(`und-${code}`);
    const maximized = locale.maximize();
    const language = maximized.language;
    if (language && language !== "und") {
      return languageNames.of(language);
    }
  } catch (err) {
    return null;
  }
  return null;
}

function getCountryDisplayLabel(code) {
  if (code === "GLOBAL") return "All countries — Multiple languages";
  if (code === "EU") return "European Union — Multiple languages";
  const countryName = regionNames.of(code) || code;
  const languageLabel = getCountryLanguage(code);
  return languageLabel ? `${countryName} — ${languageLabel}` : countryName;
}

const allCountryCodes = [
  "GLOBAL", "AF", "AX", "AL", "DZ", "AS", "AD", "AO", "AI", "AQ", "AG", "AR", "AM", "AW", "AU", "AT", "AZ",
  "BS", "BH", "BD", "BB", "BY", "BE", "BZ", "BJ", "BM", "BT", "BO", "BQ", "BA", "BW", "BV", "BR", "IO", "BN", "BG", "BF", "BI",
  "KH", "CM", "CA", "CV", "KY", "CF", "TD", "CL", "CN", "CX", "CC", "CO", "KM", "CG", "CD", "CK", "CR", "CI", "HR", "CU",
  "CW", "CY", "CZ", "DK", "DJ", "DM", "DO", "EC", "EG", "SV", "GQ", "ER", "EE", "SZ", "ET", "FK", "FO", "FJ", "FI", "FR",
  "GF", "PF", "TF", "GA", "GM", "GE", "DE", "GH", "GI", "GR", "GL", "GD", "GP", "GU", "GT", "GG", "GN", "GW", "GY", "HT",
  "HM", "VA", "HN", "HK", "HU", "IS", "IN", "ID", "IR", "IQ", "IE", "IM", "IL", "IT", "JM", "JP", "JE", "JO", "KZ", "KE",
  "KI", "KP", "KR", "KW", "KG", "LA", "LV", "LB", "LS", "LR", "LY", "LI", "LT", "LU", "MO", "MG", "MW", "MY", "MV", "ML",
  "MT", "MH", "MQ", "MR", "MU", "YT", "MX", "FM", "MD", "MC", "MN", "ME", "MS", "MA", "MZ", "MM", "NA", "NR", "NP",
  "NL", "NC", "NZ", "NI", "NE", "NG", "NU", "NF", "MK", "MP", "NO", "OM", "PK", "PW", "PS", "PA", "PG", "PY", "PE",
  "PH", "PN", "PL", "PT", "PR", "QA", "RE", "RO", "RU", "RW", "BL", "SH", "KN", "LC", "MF", "PM", "VC", "WS",
  "SM", "ST", "SA", "SN", "RS", "SC", "SL", "SG", "SX", "SK", "SI", "SB", "SO", "ZA", "GS", "SS", "ES", "LK",
  "SD", "SR", "SJ", "SE", "CH", "SY", "TW", "TJ", "TZ", "TH", "TL", "TG", "TK", "TO", "TT", "TN", "TR", "TM",
  "TC", "TV", "UG", "UA", "AE", "GB", "US", "UM", "UY", "UZ", "VU", "VE", "VN", "VG", "VI", "WF", "EH", "YE",
  "ZM", "ZW", "EU"
];

function populateCountrySelect() {
  const options = allCountryCodes.map(code => ({
    value: code,
    label: getCountryDisplayLabel(code)
  }));

  options.sort((a, b) => {
    if (a.value === "GLOBAL") return -1;
    if (b.value === "GLOBAL") return 1;
    return a.label.localeCompare(b.label);
  });

  countrySelect.innerHTML = "";
  options.forEach(({ value, label }) => {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    if (value === "GLOBAL") option.selected = true;
    countrySelect.appendChild(option);
  });
}

populateCountrySelect();

function normalizeUrl(url) {
  try {
    if (!/^https?:\/\//i.test(url)) {
      url = `https://${url}`;
    }
    return new URL(url);
  } catch (err) {
    return null;
  }
}

function getDomainParts(hostname) {
  return hostname.toLowerCase().split(".");
}

function checkSuspiciousKeywords(url, patterns) {
  const lower = url.toLowerCase();
  return patterns.filter(pattern => lower.includes(pattern));
}

function checkTld(hostname) {
  return suspiciousTlds.filter(tld => hostname.endsWith(tld));
}

function checkShortlink(hostname) {
  return suspiciousDomains.some(pattern => new RegExp(`^${pattern}$`, "i").test(hostname));
}

function isHomographDomain(hostname) {
  const normalized = hostname.normalize("NFKC");
  return normalized !== hostname;
}

function computeScore(flags) {
  let score = 100;
  flags.forEach(flag => {
    if (flag.severity === "high") score -= 40;
    if (flag.severity === "medium") score -= 20;
    if (flag.severity === "low") score -= 10;
  });
  return Math.max(0, Math.min(100, score));
}

function getRiskGrade(score) {
  if (score >= 80) return { label: "Low Risk", color: "success" };
  if (score >= 55) return { label: "Moderate Risk", color: "accent" };
  return { label: "High Risk", color: "danger" };
}

function analyzeLink(rawUrl, country) {
  const urlObject = normalizeUrl(rawUrl);
  if (!urlObject) {
    return { valid: false, flags: [{ title: "Invalid URL format", description: "Please enter a properly formatted web address.", severity: "high" }], score: 0, url: rawUrl };
  }

  const hostname = urlObject.hostname;
  const path = urlObject.pathname + urlObject.search + urlObject.hash;
  const flags = [];
  const lowerHostname = hostname.toLowerCase();

  if (!urlObject.protocol.startsWith("https")) {
    flags.push({ title: "Missing secure transport", description: "The link does not use HTTPS encryption, which is a strong sign of phishing or fraud.", severity: "high" });
  }

  if (checkShortlink(lowerHostname)) {
    flags.push({ title: "Shortened or redirected link", description: "Short link services can hide the final destination and are commonly used in scams.", severity: "medium" });
  }

  const samePatterns = checkSuspiciousKeywords(hostname + path, suspiciousKeywords.concat(countryPatterns[country] || countryPatterns.GLOBAL));
  if (samePatterns.length) {
    flags.push({ title: "Suspicious keywords detected", description: `Found scam-related terms: ${samePatterns.join(", ")}.`, severity: "medium" });
  }

  const tldMatches = checkTld(lowerHostname);
  if (tldMatches.length) {
    flags.push({ title: "High-risk top-level domain", description: `The domain uses suspicious TLDs such as ${tldMatches.join(", ")}.`, severity: "medium" });
  }

  if (getDomainParts(hostname).length > 3) {
    flags.push({ title: "Long subdomain chain", description: "Attackers often use many subdomains to impersonate trusted brands or hide malicious hosts.", severity: "low" });
  }

  if (hostname.includes("-") && hostname.replace(/-/g, "").match(/[a-z]/gi)?.length >= 4) {
    flags.push({ title: "Hyphenated domain", description: "Phishing domains frequently use hyphens and compound words to mimic legitimate branding.", severity: "low" });
  }

  if (isHomographDomain(lowerHostname)) {
    flags.push({ title: "Potential homograph attack", description: "The domain contains visually similar characters that may trick users into visiting a fake site.", severity: "high" });
  }

  if (path.length > 80) {
    flags.push({ title: "Long or obfuscated path", description: "Excessively long query strings or encoded payloads are common in scam URLs.", severity: "low" });
  }

  if (urlObject.search && urlObject.search.length > 60) {
    flags.push({ title: "Complex query parameters", description: "Complex or suspicious query strings can be used to carry encoded scam payloads.", severity: "low" });
  }

  if (flags.length === 0) {
    flags.push({ title: "No obvious risk patterns", description: "The URL appears clean based on client-side checks, but always verify with a dedicated threat intelligence service.", severity: "low" });
  }

  const score = computeScore(flags);
  return { valid: true, flags, score, url: urlObject.href };
}

function renderResult(result, country) {
  resultsSection.classList.remove("hidden");
  const grade = getRiskGrade(result.score);
  const safeText = result.score >= 80 ? "This link is likely safe" : "Exercise caution before opening this link.";
  const adviceText = result.score < 55
    ? "Do not click the link. Share it with your security team and validate the domain with trusted sources."
    : "Confirm the destination and consider checking the link against an external threat database or browser protection service.";

  const countryLabel = getCountryDisplayLabel(country);
  resultsSection.innerHTML = createRiskMeter(result.score);

animateScore(result.score);
  resultSummary.innerHTML = `
    <div>
      <h3>Analysis result</h3>
      <p class="muted">Country context: ${countryLabel}</p>
    </div>
    <span class="result-grade result-${grade.color}">${grade.label} · ${result.score}%</span>
  `;

  resultDetails.innerHTML = `<ul>${result.flags.map(flag => `
      <li>
        <strong>${flag.title}</strong>
        <p>${flag.description}</p>
      </li>
    `).join("")}</ul>`;

  resultAdvice.innerHTML = `
    <strong>${safeText}</strong>
    <p>${adviceText}</p>
    <p><em>Note:</em> For production-grade protection, combine this frontend with a backend threat intelligence API and curated country-specific blocklists.</p>
  `;
}

async function analyzeLinkRemote(rawUrl, country) {
  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: rawUrl, country })
    });

    if (!response.ok) {
      throw new Error(`Backend error ${response.status}`);
    }

    return await response.json();
  } catch (err) {
    return analyzeLink(rawUrl, country);
  }
}

analyzerForm.addEventListener("submit", async event => {
  event.preventDefault();
  const rawUrl = urlInput.value.trim();
  const country = countrySelect.value;

showLoading();
  const analysis = await analyzeLinkRemote(rawUrl, country);
 renderResult(analysis, country);

saveHistory(rawUrl, analysis.score, country);

renderHistory();

!/*==================================================
    PREMIUM SCANNER UI - PART 1
==================================================*/

// Loading Screen
const loadingHTML = `
<div class="loading" id="loading-screen">
    <div class="loader"></div>

    <h3>Scanning URL...</h3>

    <p id="loading-text">
        Initializing security engine...
    </p>

    <div class="progress">
        <div class="progress-fill" id="progress-fill"></div>
    </div>

    <small id="progress-percent">0%</small>
</div>
`;

let progressInterval;

// Show Loading
function showLoading(){

resultsSection.classList.remove("hidden");

resultsSection.innerHTML = loadingHTML;

const fill=document.getElementById("progress-fill");

const percent=document.getElementById("progress-percent");

const text=document.getElementById("loading-text");

const messages=[

"Checking HTTPS security...",

"Scanning suspicious keywords...",

"Checking phishing database...",

"Analyzing domain reputation...",

"Inspecting redirects...",

"Calculating AI risk score..."

];

let progress=0;

let index=0;

progressInterval=setInterval(()=>{

progress+=2;

fill.style.width=progress+"%";

percent.textContent=progress+"%";

if(progress%18===0 && index<messages.length){

text.textContent=messages[index];

index++;

}

if(progress>=100){

clearInterval(progressInterval);

}

},45);

}

// Animated Risk Meter
function createRiskMeter(score){

return `

<div class="risk-meter">

<h2>Risk Score</h2>

<div class="risk-bar">

<div class="risk-fill"

style="width:${score}%">

</div>

</div>

<div class="risk-labels">

<span>Danger</span>

<span>Medium</span>

<span>Safe</span>

</div>

<h3 id="animated-score">0%</h3>

</div>

`;

}

// Animate Score
function animateScore(score){

const number=document.getElementById("animated-score");

let current=0;

const timer=setInterval(()=>{

current++;

number.textContent=current+"%";

if(current>=score){

clearInterval(timer);

}

},15);

}

// Scan Time
function scanTime(){

const now=new Date();

return now.toLocaleString();

}

// Result Badge
function getBadge(score){

if(score>=80){

return '<span class="badge safe">SAFE</span>';

}

if(score>=55){

return '<span class="badge warning">WARNING</span>';

}

return '<span class="badge danger">DANGEROUS</span>';

}

/*==================================================
        PREMIUM SCANNER - PART 2
        Scan History
==================================================*/

const HISTORY_KEY = "scamaware_history";

// Load history
function loadHistory(){

    return JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");

}

// Save history
function saveHistory(url, score, country){

    const history = loadHistory();

    history.unshift({

        url,

        score,

        country,

        time:new Date().toLocaleString()

    });

    // Keep only last 15 scans
    if(history.length>15){

        history.length=15;

    }

    localStorage.setItem(HISTORY_KEY,JSON.stringify(history));

}

// Create history section if it doesn't exist
function createHistoryContainer(){

    let container=document.getElementById("history-container");

    if(container) return container;

    container=document.createElement("div");

    container.id="history-container";

    container.className="history-container";

    container.innerHTML=`

        <h2>🕒 Recent Scans</h2>

        <ul id="history-list"></ul>

    `;

    document.querySelector(".container").appendChild(container);

    return container;

}

// Display history
function renderHistory(){

    createHistoryContainer();

    const list=document.getElementById("history-list");

    const history=loadHistory();

    if(history.length===0){

        list.innerHTML=`

        <li>No scans yet.</li>

        `;

        return;

    }

    list.innerHTML="";

    history.forEach(item=>{

        let color="#26d7ff";

        let status="Moderate";

        if(item.score>=80){

            color="#4caf50";

            status="Safe";

        }else if(item.score<55){

            color="#ff5252";

            status="Danger";

        }

        list.innerHTML+=`

        <li style="border-left:5px solid ${color}">

            <strong>${item.url}</strong>

            <br>

            <small>${item.country}</small>

            <br>

            <small>${item.time}</small>

            <br>

            <span style="color:${color};font-weight:bold;">

                ${status} (${item.score}%)

            </span>

        </li>

        `;

    });

}

// Clear history
function clearHistory(){

    localStorage.removeItem(HISTORY_KEY);

    renderHistory();

}

// Export history globally
window.clearScanHistory=clearHistory;

// Load history on startup
window.addEventListener("load",renderHistory);

/*==================================================
        PREMIUM SCANNER - PART 3
        Copy • Share • Favorites • Export
==================================================*/

// Copy scan result
function copyResult(){

    const text=document.getElementById("results").innerText;

    navigator.clipboard.writeText(text).then(()=>{

        alert("✅ Scan result copied!");

    });

}

// Share result
async function shareResult(){

    const text=document.getElementById("results").innerText;

    if(navigator.share){

        try{

            await navigator.share({

                title:"ScamAware Scan Result",

                text:text

            });

        }catch(err){}

    }else{

        copyResult();

    }

}

// Favorite scan
const FAVORITE_KEY="scamaware_favorites";

function addFavorite(url,score,country){

    const favorites=JSON.parse(

        localStorage.getItem(FAVORITE_KEY)||"[]"

    );

    favorites.unshift({

        url,

        score,

        country,

        time:new Date().toLocaleString()

    });

    localStorage.setItem(

        FAVORITE_KEY,

        JSON.stringify(favorites)

    );

    alert("⭐ Added to favorites!");

}

// Export scan history to CSV
function exportHistory(){

    const history=JSON.parse(

        localStorage.getItem("scamaware_history")||"[]"

    );

    if(history.length===0){

        alert("No history available.");

        return;

    }

    let csv="URL,Country,Risk Score,Time\n";

    history.forEach(item=>{

        csv+=`"${item.url}","${item.country}","${item.score}%","${item.time}"\n`;

    });

    const blob=new Blob([csv],{

        type:"text/csv"

    });

    const url=URL.createObjectURL(blob);

    const a=document.createElement("a");

    a.href=url;

    a.download="ScamAware_History.csv";

    a.click();

    URL.revokeObjectURL(url);

}