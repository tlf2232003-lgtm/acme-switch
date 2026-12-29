(function () {
  "use strict";

  const STATE = {
    isPro: (typeof window !== "undefined" && !!window.ACME_CONFIG && window.ACME_CONFIG.offlinePro === true),
    lastAudit: null,
    lastPlan: null
  };

  const SAMPLE_CONFIG = [
    "# filename: acme-account.conf",
    "DEFAULT_ACME_SERVER='https://acme.zerossl.com/v2/DV90'",
    "EAB_KID='example_eab_kid_placeholder'",
    "EAB_HMAC_KEY='example_hmac_secret_not_real_0000'",
    "",
    "# filename: app.example.invalid.conf",
    "Le_Domain='*.app.example.invalid'",
    "Le_Keylength='ec-256'",
    "Le_RenewalDays='60'",
    "",
    "# filename: certbot-renewal.conf",
    "server = https://acme-v02.api.letsencrypt.org/directory",
    "renew_before_expiry = 30 days",
    "# cron: 0 3 1 */2 * certbot renew",
    "",
    "# filename: traefik.yml",
    "certificatesResolvers:",
    "  myresolver:",
    "    acme:",
    "      caServer: https://acme.zerossl.com/v2/DV90",
    "      keyType: EC256"
  ].join("\n");

  function redactSecrets(line) {
    return line
      .replace(/(EAB_HMAC_KEY|EAB_KID|hmacEncoded|api_key|apikey)\s*[:=]\s*['"]?[^'"\s]+['"]?/gi, "$1=[REDACTED]")
      .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[PRIVATE KEY REDACTED]");
  }

  function auditAcmeConfig(rawText) {
    const text = String(rawText || "");
    const lines = text.split(/\r?\n/);
    const findings = [];
    let currentFile = "pasted-config";

    let zerosslAcneCount = 0;
    let wildcardCount = 0;
    let leDefaultCount = 0;
    let renewalRiskCount = 0;
    let p256LeafInfoCount = 0;

    lines.forEach((line, idx) => {
      const lineNo = idx + 1;
      const fnMatch = line.match(/^#\s*filename:\s*(.+)$/i);
      if (fnMatch) {
        currentFile = fnMatch[1].trim();
        return;
      }

      const safeLine = redactSecrets(line).trim();

      if (/acme\.zerossl\.com|zerossl\.com\/v2/i.test(line)) {
        zerosslAcneCount++;
        findings.push({
          file: currentFile,
          line: lineNo,
          category: "ZeroSSL ACME Endpoint",
          severity: "warn",
          snippet: safeLine,
          guidance: "Jan 1, 2027 ZeroSSL Free limits (3 active certs, 0 wildcards) apply to Web & REST API first; ACME plan quota enforcement rolls out later in Q1 2027 (free ACME stays usable within quota). Plan quota or switch CA if you exceed 3 active certs or need wildcards."
        });
      }

      if (/api\.zerossl\.com/i.test(line)) {
        findings.push({
          file: currentFile,
          line: lineNo,
          category: "ZeroSSL REST API Endpoint",
          severity: "danger",
          snippet: safeLine,
          guidance: "Subject to ZeroSSL 2027-01-01 Free limits immediately (3 active valid certs, 0 wildcards; revoking frees a slot)."
        });
      }

      if (/\*\.[a-z0-9.-]+\.[a-z]{2,}/i.test(line)) {
        wildcardCount++;
        findings.push({
          file: currentFile,
          line: lineNo,
          category: "Wildcard Domain Detected",
          severity: "danger",
          snippet: safeLine,
          guidance: "ZeroSSL Free (0 wildcards) and Basic ($9.99/mo annual, 0 wildcards) do NOT include wildcards — ZeroSSL wildcards start at Premium ($54.99/mo annual, 1 wildcard). Let's Encrypt supports free wildcard certs via DNS-01."
        });
      }

      if (/acme-v02\.api\.letsencrypt\.org/i.test(line)) {
        leDefaultCount++;
        findings.push({
          file: currentFile,
          line: lineNo,
          category: "Let's Encrypt Classic Default",
          severity: "info",
          snippet: safeLine,
          guidance: "Starting 2027-02-10, Let's Encrypt default 'classic' profile shortens new/renewed certs to 64 days and auth reuse from 30 to 10 days (existing 90-day certs are NOT revoked; last batch expires ~2027-05-11). Already on tlsserver (45d) or shortlived? Unaffected."
        });
      }

      // Check hardcoded renewal windows >= 60 days or infrequent bi-monthly cron
      const renewDays = line.match(/(?:Le_RenewalDays|renew_before_expiry)\s*[:=]\s*['"]?(\d+)/i);
      if (renewDays) {
        const d = Number(renewDays[1]);
        if (/Le_RenewalDays/i.test(line) && d >= 55) {
          renewalRiskCount++;
          findings.push({
            file: currentFile,
            line: lineNo,
            category: "Hardcoded Renewal Interval Risk",
            severity: "danger",
            snippet: safeLine,
            guidance: `Le_RenewalDays=${d} leaves very thin margin once Let's Encrypt classic drops to 64 days on 2027-02-10 (and CA/B Forum max hits 100d on 2027-03-15, 47d on 2029-03-15). Prefer ARI or <=40d renewal threshold.`
          });
        }
      }
      if (/cron.*\*\/2/i.test(line)) {
        renewalRiskCount++;
        findings.push({
          file: currentFile,
          line: lineNo,
          category: "Infrequent Bi-Monthly Cron Risk",
          severity: "danger",
          snippet: safeLine,
          guidance: "Running cert renewal every 2 months (~60 days) can miss renewals when Let's Encrypt classic shortens to 64 days on 2027-02-10. Switch to daily/twice-daily renewal checks."
        });
      }

      // IMPORTANT GUARDRAIL: Do NOT flag end-entity ECDSA P-256 leaf keys as expiring on Mar 15!
      if (/(?:ec-256|EC256|prime256v1)/i.test(line)) {
        p256LeafInfoCount++;
        findings.push({
          file: currentFile,
          line: lineNo,
          category: "End-Entity ECDSA P-256 Key (Safe)",
          severity: "ok",
          snippet: safeLine,
          guidance: "No action required for March 15, 2027: Chrome/Edge/Apple's 2027-03-15 P-256 restriction applies to issuing CA keys (ZeroSSL enabled a new P-384 issuing CA on Dec 14, 2026), NOT your website's ECDSA P-256 leaf key."
        });
      }

      if (/EAB_HMAC_KEY|PRIVATE KEY/i.test(line)) {
        findings.push({
          file: currentFile,
          line: lineNo,
          category: "Secret / Key Detected (Masked)",
          severity: "info",
          snippet: safeLine,
          guidance: "Automatically redacted in browser view and all CSV/Markdown exports. Never upload private keys or EAB secrets."
        });
      }
    });

    const rank = { danger: 0, warn: 1, info: 2, ok: 3 };
    findings.sort((a, b) => rank[a.severity] - rank[b.severity] || a.line - b.line);

    return {
      totalFindings: findings.length,
      zerosslAcneCount,
      wildcardCount,
      leDefaultCount,
      renewalRiskCount,
      p256LeafInfoCount,
      findings
    };
  }

  function evaluateZeroSslPlan(activeCerts, wildcards) {
    const certs = Math.max(0, Math.floor(Number(activeCerts) || 0));
    const wc = Math.max(0, Math.floor(Number(wildcards) || 0));

    if (wc === 0 && certs <= 3) {
      return {
        tier: "ZeroSSL Free ($0)",
        annualCost: 0,
        monthlyOpt: 0,
        note: "Fits within Free quota (3 active valid certs, 0 wildcards). Revoking unused certs frees slots. Jan 1 applies to Web/REST API; ACME quota enforcement starts later in Q1 2027."
      };
    }
    if (wc === 0 && certs <= 10) {
      return {
        tier: "ZeroSSL Basic ($9.99/mo annual / $119.88/yr; or $13.99/mo monthly)",
        annualCost: 119.88,
        monthlyOpt: 13.99,
        note: "Covers up to 10 active certs, 0 wildcards. (Does NOT include wildcard support.)"
      };
    }
    if (wc <= 1 && certs <= 50) {
      return {
        tier: "ZeroSSL Premium ($54.99/mo annual / $659.88/yr)",
        annualCost: 659.88,
        monthlyOpt: null,
        note: "Wildcard support on ZeroSSL starts at Premium (1 wildcard, 50 active certs). For free wildcard ACME via DNS-01, consider Let's Encrypt (64-day classic default from 2027-02-10)."
      };
    }
    return {
      tier: "Exceeds ZeroSSL Premium (1 wildcard / 50 certs) — Custom / Enterprise or Multi-CA ACME",
      annualCost: null,
      monthlyOpt: null,
      note: "Exceeds 50 active certs or >1 wildcard. Evaluate Let's Encrypt ACME or verify other CAs directly from their official pricing pages."
    };
  }

  function buildMarkdownBrief(audit, plan) {
    const lines = [
      "# ACMESwitch — 2027 ZeroSSL, Let's Encrypt & CA/B Forum Readiness Report",
      "",
      "## Verified 2027–2029 TLS Milestones",
      "- **2027-01-01 (ZeroSSL Web & REST API)**: Free plan = 3 active valid certs, 0 wildcards (revoking frees a slot). ACME is NOT cut off Jan 1 — ZeroSSL plans to enforce plan quotas on ACME later in Q1 2027.",
      "- **2027-02-10 (Let's Encrypt)**: Default `classic` profile shortens new/renewed certs to **64 days** & authorization reuse 30d → **10 days** (existing 90-day certs not revoked; last batch expires ~2027-05-11; `tlsserver` 45d / `shortlived` unaffected).",
      "- **2027-03-15 (CA/B Forum & Issuing CA Keys)**: Max public cert validity drops to **100 days** (ending 200d; **47 days** starts **2029-03-15**, not 2027). Chrome/Edge/Apple stop trusting **P-256 issuing CA keys** (does NOT invalidate website ECDSA P-256 leaf keys).",
      "",
      "## ZeroSSL Plan Sizing",
      `- **Matched ZeroSSL Tier**: ${plan.tier}`,
      `- **Note**: ${plan.note}`,
      "",
      "## Local Config Audit Findings (Secrets Redacted)",
      "| File | Line | Category | Snippet | Guidance |",
      "|---|---:|---|---|---|"
    ];
    (audit.findings || []).forEach((f) => {
      lines.push(`| ${f.file} | ${f.line} | ${f.category} | \`${f.snippet.replace(/\|/g, "\\|")}\` | ${f.guidance} |`);
    });
    return lines.join("\n");
  }

  function buildIcsCalendar() {
    return [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//ACMESwitch//2027 TLS & ACME Cutover//EN",
      "BEGIN:VEVENT",
      "UID:acmeswitch-zerossl-20270101@example.invalid",
      "DTSTART;VALUE=DATE:20270101",
      "DTEND;VALUE=DATE:20270102",
      "SUMMARY:ZeroSSL 2027 Plans Effective for Web & REST API (ACME Quota Later in Q1)",
      "DESCRIPTION:ZeroSSL Free plan = 3 active valid certs, 0 wildcards for Web & REST API starting 2027-01-01. ACME plan quota enforcement rolls out later in Q1 2027.",
      "END:VEVENT",
      "BEGIN:VEVENT",
      "UID:acmeswitch-le64-20270210@example.invalid",
      "DTSTART;VALUE=DATE:20270210",
      "DTEND;VALUE=DATE:20270211",
      "SUMMARY:Let's Encrypt Classic Profile Shortens to 64 Days (Auth Reuse 10 Days)",
      "DESCRIPTION:New/renewed Let's Encrypt classic certs become 64 days (auth reuse 30d->10d). Existing 90-day certs remain valid until expiry (~2027-05-11).",
      "END:VEVENT",
      "BEGIN:VEVENT",
      "UID:acmeswitch-cab100-20270315@example.invalid",
      "DTSTART;VALUE=DATE:20270315",
      "DTEND;VALUE=DATE:20270316",
      "SUMMARY:CA/B Forum 100-Day Max Cert Validity & P-256 Issuing CA Key Cutoff",
      "DESCRIPTION:Public TLS certs capped at 100 days (47 days begins 2029-03-15). P-256 restriction applies to issuing CA keys, not website P-256 leaf keys.",
      "END:VEVENT",
      "END:VCALENDAR"
    ].join("\r\n");
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      SAMPLE_CONFIG,
      redactSecrets,
      auditAcmeConfig,
      evaluateZeroSslPlan,
      buildMarkdownBrief,
      buildIcsCalendar
    };
    return;
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function renderAudit() {
    const res = auditAcmeConfig(document.getElementById("configInput").value);
    STATE.lastAudit = res;
    document.getElementById("kpiZero").textContent = res.zerosslAcneCount;
    document.getElementById("kpiWild").textContent = res.wildcardCount;
    document.getElementById("kpiRenew").textContent = res.renewalRiskCount;
    document.getElementById("kpiLeaf").textContent = res.p256LeafInfoCount;

    const tbody = document.getElementById("auditBody");
    tbody.innerHTML = "";
    res.findings.forEach((f) => {
      const tr = document.createElement("tr");
      tr.innerHTML =
        "<td><code>" + escapeHtml(f.file) + ":" + f.line + "</code></td>" +
        "<td><span class='pill " + f.severity + "'>" + escapeHtml(f.category) + "</span></td>" +
        "<td><code>" + escapeHtml(f.snippet) + "</code></td>" +
        "<td>" + escapeHtml(f.guidance) + "</td>";
      tbody.appendChild(tr);
    });
  }

  function renderPlan() {
    const certs = document.getElementById("certsInput").value;
    const wilds = document.getElementById("wildInput").value;
    const plan = evaluateZeroSslPlan(certs, wilds);
    STATE.lastPlan = plan;
    document.getElementById("planTier").textContent = plan.tier;
    document.getElementById("planNote").textContent = plan.note;
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("configInput").value = SAMPLE_CONFIG;

    document.getElementById("runAuditBtn").addEventListener("click", renderAudit);
    document.getElementById("loadSampleBtn").addEventListener("click", () => {
      document.getElementById("configInput").value = SAMPLE_CONFIG;
      renderAudit();
    });

    document.getElementById("fileInput").addEventListener("change", async (e) => {
      const files = Array.from(e.target.files || []);
      if (!files.length) return;
      const chunks = [];
      for (const f of files) {
        chunks.push("# filename: " + f.name + "\n" + (await f.text()));
      }
      document.getElementById("configInput").value = chunks.join("\n\n");
      renderAudit();
    });

    document.getElementById("certsInput").addEventListener("input", renderPlan);
    document.getElementById("wildInput").addEventListener("input", renderPlan);

    document.getElementById("exportCsvBtn").addEventListener("click", () => {
      const rows = (STATE.lastAudit && STATE.lastAudit.findings) || [];
      const limit = STATE.isPro ? rows.length : Math.min(10, rows.length);
      const header = "file,line,category,severity,snippet_masked,guidance";
      const body = rows.slice(0, limit).map((f) =>
        ['"' + f.file.replace(/"/g, '""') + '"', f.line, '"' + f.category + '"', f.severity, '"' + f.snippet.replace(/"/g, '""') + '"', '"' + f.guidance.replace(/"/g, '""') + '"'].join(",")
      );
      downloadFile("acmeswitch-2027-audit.csv", [header].concat(body).join("\n"), "text/csv;charset=utf-8");
    });

    document.getElementById("exportMdBtn").addEventListener("click", () => {
      if (!STATE.isPro) {
        alert("2027 TLS Readiness Markdown Report is a Pro feature. Use the Pro offline package.");
        return;
      }
      downloadFile("acmeswitch-2027-readiness.md", buildMarkdownBrief(STATE.lastAudit, STATE.lastPlan), "text/markdown;charset=utf-8");
    });

    document.getElementById("exportIcsBtn").addEventListener("click", () => {
      if (!STATE.isPro) {
        alert("Deadline .ICS export is a Pro feature. Use the Pro offline package.");
        return;
      }
      downloadFile("acmeswitch-2027-tls-deadlines.ics", buildIcsCalendar(), "text/calendar;charset=utf-8");
    });


    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-tab");
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        document.getElementById(target).classList.add("active");
      });
    });

    renderAudit();
    renderPlan();
  });
})();

;(function () {
  function renderProPurchase() {
    var cfg = window.ACME_CONFIG || {};
    var box = document.getElementById("pro-purchase");
    if (!box) return;
    var price = cfg.proPriceLabel || ("$" + (cfg.proPriceUsd || cfg.priceUsd));
    if (!/one[ -]?time/i.test(price)) price += " one-time";
    document.getElementById("pro-purchase-price").textContent = price;
    var target = document.getElementById("pro-checkout");
    target.textContent = "";
    var url = typeof cfg.checkoutUrl === "string" ? cfg.checkoutUrl.trim() : "";
    if (url && /^https:\/\//i.test(url)) {
      var link = document.createElement("a");
      link.id = "pro-get-link";
      link.className = "btn";
      link.href = url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "Get Pro";
      target.appendChild(link);
    } else {
      target.textContent = "Coming soon on SellApp";
    }
    if (cfg.offlinePro === true) {
      target.textContent = "You are using the Pro offline package.";
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", renderProPurchase);
  else renderProPurchase();
})();
