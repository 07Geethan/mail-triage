"use strict";

const byId = (id) => document.getElementById(id);
const tabs = Array.from(document.querySelectorAll("[data-tab]"));
const samples = Array.from(document.querySelectorAll("[data-sample]"));
const dropZone = byId("drop-zone");
const fileInput = byId("file-input");
const hostedDemo = document.body.dataset.mode === "demo";
const reportSection = byId("report");
const exportButton = byId("export");
let report;
let currentRequest;

function display(value) {
  // Expose invisible direction controls and line breaks in untrusted email text.
  return String(value).replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/gu,
    (character) => "\\u" + character.codePointAt(0).toString(16).padStart(4, "0"));
}

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = display(text);
  if (className) node.className = className;
  return node;
}

function selectTab(active) {
  for (const tab of tabs) {
    const isActive = tab === active;
    tab.setAttribute("aria-selected", String(isActive));
    tab.tabIndex = isActive ? 0 : -1;
    byId(tab.dataset.tab).hidden = !isActive;
  }
}

for (const [index, tab] of tabs.entries()) {
  tab.addEventListener("click", () => selectTab(tab));
  tab.addEventListener("keydown", (event) => {
    const destinations = {
      ArrowLeft: (index + tabs.length - 1) % tabs.length,
      ArrowRight: (index + 1) % tabs.length,
      Home: 0,
      End: tabs.length - 1,
    };
    if (!Object.hasOwn(destinations, event.key)) return;
    event.preventDefault();
    const next = tabs[destinations[event.key]];
    selectTab(next);
    next.focus();
  });
}

function renderSummary(result) {
  const badge = byId("risk-badge");
  badge.textContent = result.level[0].toUpperCase() + result.level.slice(1) + " risk";
  badge.className = "risk-badge " + result.level;
  byId("score").textContent = result.score;
  byId("max-score").textContent = "/ " + result.max_score;
  byId("risk-summary").textContent = "Heuristic score for analyst review";
  byId("finding-count").textContent = result.findings.length;
  byId("link-count").textContent = result.urls.length;
  const { medium, high } = result.thresholds;
  byId("low-range").textContent = "Low · 0–" + (medium - 1);
  byId("medium-range").textContent = "Medium · " + medium + "–" + (high - 1);
  byId("high-range").textContent = "High · " + high + "+";
  for (const band of document.querySelectorAll("[data-level]")) {
    band.setAttribute("aria-current", String(band.dataset.level === result.level));
  }
}

function renderFindings(result) {
  const rows = result.findings.map((finding) => {
    const row = element("tr");
    const indicator = element("td");
    indicator.append(element("strong", finding.title), element("p", finding.reason, "reason"));
    const evidence = element("td");
    evidence.append(...finding.evidence.map((line) => element("code", line, "evidence-line")));
    const points = element("td");
    points.append(element("span", "+" + finding.points, "points"));
    row.append(indicator, evidence, points);
    return row;
  });
  byId("finding-rows").replaceChildren(...rows);
  byId("findings-table").hidden = rows.length === 0;
  byId("no-findings").hidden = rows.length !== 0;
}

function renderDetails(result) {
  const labels = { from: "From", reply_to: "Reply-To", subject: "Subject", date: "Date" };
  byId("header-list").replaceChildren(...Object.entries(labels).map(([key, label]) => {
    const row = element("div");
    row.append(element("dt", label), element("dd", result.headers[key] || "Missing"));
    return row;
  }));

  const titles = new Map(result.rules.map((rule) => [rule.id, rule.title]));
  byId("url-list").replaceChildren(...(result.urls.length ? result.urls.map((entry) => {
    const row = element("li");
    const detail = entry.error || ["Host: " + entry.host, ...entry.indicators.map((id) => titles.get(id))].join(" · ");
    row.append(element("code", entry.url, "evidence-line"), element("span", detail, "artifact-detail"));
    return row;
  }) : [element("li", "No HTTP or HTTPS URLs found in the plain-text body.", "muted")]));

  byId("attachment-list").replaceChildren(...(result.attachments.length ? result.attachments.map((file) => {
    const row = element("li");
    row.append(element("strong", file.name || "Unnamed attachment"), element("span", file.content_type, "artifact-detail"));
    return row;
  }) : [element("li", "No attachment metadata found.", "muted")]));

  byId("rule-list").replaceChildren(...result.rules.map((rule) => {
    const row = element("li");
    row.append(element("strong", rule.title + " · +" + rule.points), element("span", rule.reason, "artifact-detail"));
    return row;
  }));
  byId("notes-card").hidden = result.notes.length === 0;
  byId("notes-list").replaceChildren(...result.notes.map((note) => element("li", note)));
  byId("actions-list").replaceChildren(...result.recommended_actions.map((action) => element("li", action)));
}

function showError(message) {
  const error = byId("file-error");
  error.textContent = message;
  error.hidden = false;
  if (!report) byId("initial-status").textContent = hostedDemo
    ? "Choose a demo email." : "Choose a demo email or upload a saved message.";
}

async function loadReport(url, options, sample) {
  currentRequest?.abort();
  const request = new AbortController();
  currentRequest = request;
  byId("file-error").hidden = true;
  exportButton.disabled = true;
  byId("analysis-status").textContent = "Analyzing email.";
  let result;
  try {
    const response = await fetch(url, { ...options, signal: request.signal });
    result = await response.json();
    if (!response.ok) throw new Error(result.error || "Analysis failed.");
  } catch (error) {
    if (request.signal.aborted) return;
    const connectionError = hostedDemo ? "Could not load the demo report." : "Could not reach the local analyzer.";
    showError(error instanceof TypeError ? connectionError : error.message);
    byId("analysis-status").textContent = "Analysis failed.";
    exportButton.disabled = !report;
    return;
  }
  if (request.signal.aborted) return;

  renderSummary(result);
  renderFindings(result);
  renderDetails(result);
  byId("report-filename").textContent = display(result.filename);
  byId("report-subject").textContent = display(result.headers.subject || "(No subject)");
  report = result;
  for (const button of samples) {
    button.setAttribute("aria-pressed", String(button.dataset.sample === sample));
  }
  selectTab(tabs[0]);
  byId("initial-status").hidden = true;
  reportSection.hidden = false;
  byId("analysis-status").textContent = "Analysis complete. " + result.level + " risk, " + result.score + " points.";
  exportButton.disabled = false;
}

function loadSample(name) {
  const url = hostedDemo ? "/samples/" + name + ".json" : "/api/samples/" + name;
  loadReport(url, {}, name);
}

function loadFile(file) {
  if (!file) return;
  if (!/\.eml$/i.test(file.name)) return showError("Choose a saved .eml file.");
  if (file.size === 0) return showError("The email file is empty.");
  if (file.size > 5 * 1024 * 1024) return showError("The email file exceeds the 5 MiB limit.");
  loadReport("/api/analyze?filename=" + encodeURIComponent(file.name), {
    method: "POST",
    headers: { "Content-Type": "message/rfc822" },
    body: file,
  });
}

for (const button of samples) {
  button.addEventListener("click", () => loadSample(button.dataset.sample));
}
if (!hostedDemo) {
  fileInput.addEventListener("change", () => {
    loadFile(fileInput.files[0]);
    fileInput.value = "";
  });
  dropZone.addEventListener("dragover", (event) => {
    event.preventDefault();
    dropZone.classList.add("drag-active");
  });
  dropZone.addEventListener("dragleave", (event) => {
    if (!dropZone.contains(event.relatedTarget)) dropZone.classList.remove("drag-active");
  });
  dropZone.addEventListener("drop", (event) => {
    event.preventDefault();
    dropZone.classList.remove("drag-active");
    if (event.dataTransfer.files.length > 1) return showError("Choose one .eml file at a time.");
    loadFile(event.dataTransfer.files[0]);
  });
}
window.addEventListener("dragover", (event) => event.preventDefault());
window.addEventListener("drop", (event) => event.preventDefault());

exportButton.addEventListener("click", () => {
  if (!report) return;
  const blob = new Blob([JSON.stringify(report, null, 2) + "\n"], { type: "application/json" });
  const address = URL.createObjectURL(blob);
  const link = element("a");
  link.href = address;
  link.download = "mail-triage-report.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(address), 1000);
});

loadSample("suspicious.eml");
