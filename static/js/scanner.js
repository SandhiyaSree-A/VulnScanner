/* VulnScanner — front-end scan controller */

"use strict";

const STEPS = [
  "Resolving host",
  "Port scan",
  "Banner grabbing",
  "Vuln analysis",
  "Calculating risk",
];

// ── helpers ───────────────────────────────────────────────────────────────────

const $ = id => document.getElementById(id);

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function setProgress(pct) {
  const el = $("progressFill");
  if (el) el.style.width = pct + "%";
}

function setStep(i) {
  document.querySelectorAll(".step-chip").forEach((el, idx) => {
    el.classList.remove("active", "done");
    if (idx < i)      el.classList.add("done");
    else if (idx === i) el.classList.add("active");
  });
}

function showError(msg) {
  const bar = $("errorBar");
  if (!bar) return;
  bar.classList.remove("hidden");
  bar.querySelector(".err-msg").textContent = msg;
}

function hideError() {
  const bar = $("errorBar");
  if (bar) bar.classList.add("hidden");
}

// ── main scan function ────────────────────────────────────────────────────────

async function startScan() {
  const input = $("targetInput");
  const btn   = $("scanBtn");
  const prog  = $("scanProgress");

  const target = (input?.value || "").trim();
  if (!target) { showError("Please enter a target domain or IP address."); return; }

  hideError();
  btn.disabled = true;
  btn.textContent = "SCANNING…";
  prog.style.display = "block";

  // animated progress simulation
  setProgress(5);  setStep(0); await sleep(350);
  setProgress(20); setStep(1); await sleep(400);
  setProgress(40); setStep(2);

  try {
    const resp = await fetch("/api/scan", {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ target }),
    });

    setProgress(70); setStep(3); await sleep(300);

    const data = await resp.json();

    if (!resp.ok || data.error) {
      showError(data.error || "Scan failed. Check the target and try again.");
      prog.style.display = "none";
      btn.disabled = false;
      btn.textContent = "SCAN TARGET";
      return;
    }

    setProgress(90); setStep(4); await sleep(250);
    setProgress(100);
    await sleep(300);

    // redirect to results page
    window.location.href = data.redirect;

  } catch (e) {
    showError("Network error — is the Flask server running?");
    prog.style.display = "none";
    btn.disabled = false;
    btn.textContent = "SCAN TARGET";
  }
}

// ── init ──────────────────────────────────────────────────────────────────────

document.addEventListener("DOMContentLoaded", () => {
  const input = $("targetInput");
  if (input) {
    input.addEventListener("keydown", e => {
      if (e.key === "Enter") startScan();
    });
  }

  // build step chips from STEPS array
  const stepRow = $("stepRow");
  if (stepRow) {
    STEPS.forEach(s => {
      const chip = document.createElement("span");
      chip.className = "step-chip";
      chip.textContent = s;
      stepRow.appendChild(chip);
    });
  }
});
