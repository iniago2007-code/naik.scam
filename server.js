const express = require("express");
const path = require("path");
const fs = require("fs");
const cors = require("cors");

const app = express();
const port = process.env.PORT || 3000;
const databasePath = path.join(__dirname, "database", "scamaware.json");
const db = JSON.parse(fs.readFileSync(databasePath, "utf8"));

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname)));

function normalizeUrl(rawUrl) {
  try {
    const normalized = /^https?:\/\//i.test(rawUrl) ? rawUrl : `https://${rawUrl}`;
    return new URL(normalized);
  } catch (err) {
    return null;
  }
}

function getHostnameParts(hostname) {
  return hostname.toLowerCase().split(".");
}

function checkPatterns(text, patterns) {
  return patterns.filter(pattern => text.includes(pattern.toLowerCase()));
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

function analyzeUrl(urlObject, rawUrl, country) {
  const hostname = urlObject.hostname.toLowerCase();
  const pathQuery = `${urlObject.pathname}${urlObject.search}${urlObject.hash}`.toLowerCase();
  const flags = [];
  const countryPatterns = db.countryPatterns[country] || [];
  const lookupPatterns = [...db.globalKeywords, ...countryPatterns];

  if (!urlObject.protocol.startsWith("https")) {
    flags.push({
      title: "Missing secure transport",
      description: "The site does not use HTTPS, which is a common trait of phishing and scam pages.",
      severity: "high"
    });
  }

  if (db.shortenerDomains.includes(hostname)) {
    flags.push({
      title: "Shortened or redirected link",
      description: "Short-link services can hide the final destination, making scams harder to identify.",
      severity: "medium"
    });
  }

  const keywordHits = checkPatterns(`${hostname}${pathQuery}`, lookupPatterns);
  if (keywordHits.length > 0) {
    flags.push({
      title: "Suspicious scam keywords",
      description: `Detected suspicious keywords or brand patterns: ${[...new Set(keywordHits)].join(", ")}.`,
      severity: "medium"
    });
  }

  const tldHits = db.suspiciousTlds.filter(tld => hostname.endsWith(tld));
  if (tldHits.length > 0) {
    flags.push({
      title: "High-risk top-level domain",
      description: `The domain uses suspicious top-level domains: ${tldHits.join(", ")}.`,
      severity: "medium"
    });
  }

  const hostParts = getHostnameParts(hostname);
  if (hostParts.length > 3) {
    flags.push({
      title: "Long subdomain chain",
      description: "Long or deeply nested subdomains are often used to impersonate legitimate brands.",
      severity: "low"
    });
  }

  if (hostname.includes("-") && hostname.replace(/-/g, "").match(/[a-z]/gi)?.length >= 4) {
    flags.push({
      title: "Hyphenated domain",
      description: "Hyphenated domains are frequently used in phishing URLs to resemble trusted brands.",
      severity: "low"
    });
  }

  if (hostname.startsWith("xn--")) {
    flags.push({
      title: "Potential homograph domain",
      description: "This domain uses punycode encoding, which is commonly linked to look-alike scam domains.",
      severity: "high"
    });
  }

  if (pathQuery.length > 80) {
    flags.push({
      title: "Long or obfuscated path",
      description: "Very long paths or query strings can hide malicious payloads or redirected destinations.",
      severity: "low"
    });
  }

  if (urlObject.search && urlObject.search.length > 60) {
    flags.push({
      title: "Complex query string",
      description: "Large or complicated query parameters are often used to deliver scam payloads.",
      severity: "low"
    });
  }

  if (flags.length === 0) {
    flags.push({
      title: "No obvious risk detected",
      description: "This link appears clean based on the ScamAware dataset, but always verify with additional signals.",
      severity: "low"
    });
  }

  const score = computeScore(flags);
  const grade = getRiskGrade(score);
  const advice = score < 55
    ? "Do not click the link and verify it with a trusted source or security team."
    : "Review the domain carefully and consider additional validation from an external threat intelligence source.";

  return {
    valid: true,
    url: urlObject.href,
    score,
    grade,
    flags,
    country,
    advice,
    source: "scamaware-db"
  };
}

app.post("/api/analyze", (req, res) => {
  const { url, country = "GLOBAL" } = req.body || {};
  if (!url || typeof url !== "string") {
    return res.status(400).json({ error: "Request body must include a valid url string." });
  }

  const urlObject = normalizeUrl(url);
  if (!urlObject) {
    return res.json({
      valid: false,
      url,
      score: 0,
      country,
      flags: [{
        title: "Invalid URL format",
        description: "Please provide a properly formatted website address.",
        severity: "high"
      }],
      advice: "Correct the URL and try again.",
      source: "scamaware-db"
    });
  }

  const result = analyzeUrl(urlObject, url, country);
  res.json(result);
});

app.listen(port, () => {
  console.log(`ScamAware backend running at http://localhost:${port}`);
});
