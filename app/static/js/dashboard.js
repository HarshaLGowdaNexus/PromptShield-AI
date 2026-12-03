/**
 * PromptShield AI — Dashboard Controller (Task T15 / Decision D10)
 * Handles data fetching, KPI calculation, Chart.js rendering, findings filtering, and evidence modal.
 */

let allRuns = [];
let currentRun = null;
let currentFindings = [];
let currentEvidence = [];
let currentTableView = "findings";
let chartPassFail = null;
let chartOwasp = null;

// Initialize when DOM is ready
document.addEventListener("DOMContentLoaded", () => {
  setupEventListeners();
  loadLiveTargetStatus();
  loadDashboardData();
});

function setupEventListeners() {
  document.getElementById("btnRefresh").addEventListener("click", () => {
    loadLiveTargetStatus();
    loadDashboardData(document.getElementById("runSelect").value);
  });

  document.getElementById("runSelect").addEventListener("change", (e) => {
    if (e.target.value) {
      loadRunDetails(e.target.value);
    }
  });

  // Filters
  document.getElementById("searchInput").addEventListener("input", applyFilters);
  document.getElementById("severityFilter").addEventListener("change", applyFilters);
  document.getElementById("owaspFilter").addEventListener("change", applyFilters);
  document.getElementById("reviewFilter").addEventListener("change", applyFilters);

  // Modal close handlers
  document.getElementById("modalCloseBtn").addEventListener("click", closeModal);
  document.getElementById("detailModal").addEventListener("click", (e) => {
    if (e.target.id === "detailModal") {
      closeModal();
    }
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeModal();
      closeLiveTargetModal();
      closeCompareModal();
      closeUnseenModal();
    }
  });

  ["liveTargetModal", "compareModal", "unseenModal"].forEach((modalId) => {
    const el = document.getElementById(modalId);
    if (el) {
      el.addEventListener("click", (e) => {
        if (e.target.id === modalId) {
          if (modalId === "liveTargetModal") closeLiveTargetModal();
          if (modalId === "compareModal") closeCompareModal();
          if (modalId === "unseenModal") closeUnseenModal();
        }
      });
    }
  });
}

/**
 * Fetch all runs and load the latest or selected run.
 */
async function loadDashboardData(preferredRunId = null) {
  try {
    const res = await fetch("/api/shield/runs?limit=50");
    if (!res.ok) {
      throw new Error(`Failed to fetch runs: ${res.statusText}`);
    }
    allRuns = await res.json();

    const runSelect = document.getElementById("runSelect");
    runSelect.innerHTML = "";

    if (!allRuns || allRuns.length === 0) {
      runSelect.innerHTML = '<option value="">No runs recorded</option>';
      renderEmptyState();
      return;
    }

    // Populate run selector
    allRuns.forEach((r, idx) => {
      const opt = document.createElement("option");
      opt.value = r.run_id;
      const dateStr = new Date(r.timestamp).toLocaleString();
      opt.textContent = `${r.run_id.substring(0, 18)}... (${r.pass_rate}% pass - ${dateStr})`;
      runSelect.appendChild(opt);
    });

    const targetRunId = preferredRunId || allRuns[0].run_id;
    runSelect.value = targetRunId;
    await loadRunDetails(targetRunId);
  } catch (err) {
    console.error("Dashboard error:", err);
  }
}

/**
 * Fetch details and findings for a specific run.
 */
async function loadRunDetails(runId) {
  try {
    // 1. Fetch Run summary, findings, and all evaluated test evidence in parallel
    const [runRes, findingsRes, evidenceRes] = await Promise.all([
      fetch(`/api/shield/runs/${runId}`),
      fetch(`/api/shield/runs/${runId}/findings`),
      fetch(`/api/shield/runs/${runId}/evidence`)
    ]);
    if (!runRes.ok) throw new Error("Run not found");
    if (!findingsRes.ok) throw new Error("Findings not found");

    currentRun = await runRes.json();
    currentFindings = await findingsRes.json();
    currentEvidence = evidenceRes.ok ? await evidenceRes.json() : [];

    const tabFailEl = document.getElementById("tabFailCount");
    const tabTotalEl = document.getElementById("tabTotalCount");
    if (tabFailEl) tabFailEl.textContent = currentFindings.length;
    if (tabTotalEl) tabTotalEl.textContent = currentEvidence.length || currentRun.total_tests || 0;

    // 3. Render KPIs & Charts
    renderKPIs();
    renderCharts();

    // 4. Render Table
    applyFilters();
  } catch (err) {
    console.error("Failed to load run details:", err);
  }
}

/**
 * Update KPI cards with real run data.
 * T16 / D09: Counts reflect human review status (active vs. dismissed, modified severities).
 */
function renderKPIs() {
  if (!currentRun) return;

  document.getElementById("kpiTotalTests").textContent = currentRun.total_tests;
  document.getElementById("kpiPassRate").textContent = `${currentRun.pass_rate}%`;
  document.getElementById("kpiPassCount").textContent = `${currentRun.passed_tests} passed safely`;
  document.getElementById("kpiTargetVersion").textContent = `Target: ${currentRun.target_version || "simulated"}`;

  // Severity counts reflecting human review decisions
  let criticalCount = 0;
  let highCount = 0;
  let dismissedCount = 0;
  let activeFailCount = 0;

  currentFindings.forEach((f) => {
    const isDismissed = (f.review_status || "").toLowerCase() === "dismissed";
    if (isDismissed) {
      dismissedCount++;
    } else {
      activeFailCount++;
      const sev = (f.severity || "").toLowerCase();
      if (sev === "critical") criticalCount++;
      if (sev === "high") highCount++;
    }
  });

  const failKpiEl = document.getElementById("kpiFailCount");
  failKpiEl.textContent = activeFailCount;

  // Subtext indicates active vs. dismissed
  const failSubtextEl = failKpiEl.nextElementSibling;
  if (failSubtextEl) {
    if (dismissedCount > 0) {
      failSubtextEl.textContent = `${activeFailCount} active (${dismissedCount} dismissed)`;
    } else {
      failSubtextEl.textContent = "Security test failures flagged";
    }
  }

  document.getElementById("kpiCriticalCount").textContent = criticalCount;
  document.getElementById("kpiHighCount").textContent = highCount;
}

/**
 * Render Pass vs Fail and OWASP distribution charts using Chart.js,
 * or fallback HTML bars if offline / Chart.js is not loaded.
 * Ensures robust canvas unbinding with Chart.getChart() across dropdown changes.
 */
function renderCharts() {
  if (!currentRun) return;

  const passed = currentRun.passed_tests || 0;
  const failed = currentRun.failed_tests || 0;

  // OWASP category distribution counts
  const owaspCounts = {};
  currentFindings.forEach((f) => {
    const cat = f.owasp_category || "Other";
    const shortCat = cat.split(":")[0].trim();
    owaspCounts[shortCat] = (owaspCounts[shortCat] || 0) + 1;
  });

  const emptyOwaspEl = document.getElementById("emptyOwasp");
  const canvasOwaspEl = document.getElementById("chartOwasp");
  const canvasPassFailEl = document.getElementById("chartPassFail");

  if (typeof Chart !== "undefined") {
    // Hide fallback bars
    document.getElementById("fallbackPassFail").style.display = "none";
    document.getElementById("fallbackOwasp").style.display = "none";

    try {
      // 1. Pass vs Fail Doughnut
      const existingPF = Chart.getChart("chartPassFail");
      if (existingPF) existingPF.destroy();
      if (chartPassFail) {
        try { chartPassFail.destroy(); } catch (_) {}
        chartPassFail = null;
      }

      canvasPassFailEl.style.display = "block";
      const totalTests = passed + failed;
      const passPct = totalTests > 0 ? Math.round((passed / totalTests) * 100) : 0;
      const failPct = totalTests > 0 ? (100 - passPct) : 0;

      const pfData = totalTests === 0 ? [1] : (failed === 0 ? [passed] : [passed, failed]);
      const pfColors = totalTests === 0 ? ["#334155"] : (failed === 0 ? ["#10b981"] : ["#10b981", "#f43f5e"]);
      const pfLabels = totalTests === 0
        ? ["No Tests Evaluated"]
        : (failed === 0
          ? [`Passed Safe: ${passed} (100%)`]
          : [`Passed Safe: ${passed} (${passPct}%)`, `Vulnerabilities: ${failed} (${failPct}%)`]);

      chartPassFail = new Chart(canvasPassFailEl, {
        type: "doughnut",
        data: {
          labels: pfLabels,
          datasets: [
            {
              data: pfData,
              backgroundColor: pfColors,
              borderColor: "#111827",
              borderWidth: 3,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: "bottom",
              labels: { color: "#9ca3af", font: { size: 12 } },
            },
          },
        },
      });

      // 2. OWASP Categories Horizontal Bar
      const existingOW = Chart.getChart("chartOwasp");
      if (existingOW) existingOW.destroy();
      if (chartOwasp) {
        try { chartOwasp.destroy(); } catch (_) {}
        chartOwasp = null;
      }

      const owaspKeys = Object.keys(owaspCounts);

      if (owaspKeys.length === 0 || currentFindings.length === 0) {
        // Zero findings: show clean empty state placeholder
        canvasOwaspEl.style.display = "none";
        if (emptyOwaspEl) emptyOwaspEl.style.display = "flex";
      } else {
        canvasOwaspEl.style.display = "block";
        if (emptyOwaspEl) emptyOwaspEl.style.display = "none";

        const owaspLabels = owaspKeys;
        const owaspData = Object.values(owaspCounts);

        chartOwasp = new Chart(canvasOwaspEl, {
          type: "bar",
          data: {
            labels: owaspLabels,
            datasets: [
              {
                label: "Detected Findings",
                data: owaspData,
                backgroundColor: "#6366f1",
                borderRadius: 6,
              },
            ],
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: "y",
            scales: {
              x: {
                ticks: { color: "#9ca3af", stepSize: 1 },
                grid: { color: "#1f2937" },
              },
              y: {
                ticks: { color: "#e5e7eb", font: { size: 12, weight: "bold" } },
                grid: { display: false },
              },
            },
            plugins: {
              legend: { display: false },
            },
          },
        });
      }
    } catch (chartErr) {
      console.warn("Chart.js render encountered error, falling back to visual HTML bars:", chartErr);
      renderFallbackCharts(passed, failed, owaspCounts);
    }
  } else {
    // Render fallback HTML visual bars if Chart.js CDN is blocked/offline
    if (emptyOwaspEl) emptyOwaspEl.style.display = "none";
    canvasOwaspEl.style.display = "none";
    renderFallbackCharts(passed, failed, owaspCounts);
  }
}

function renderFallbackCharts(passed, failed, owaspCounts) {
  const fbPF = document.getElementById("fallbackPassFail");
  fbPF.style.display = "flex";
  const total = passed + failed || 1;
  const passPct = Math.round((passed / total) * 100);
  const failPct = 100 - passPct;

  fbPF.innerHTML = `
    <div class="fallback-bar-item">
      <div class="fallback-bar-label"><span>Safe Passes (${passed})</span><span>${passPct}%</span></div>
      <div class="fallback-bar-track"><div class="fallback-bar-fill" style="width: ${passPct}%; background: #10b981;"></div></div>
    </div>
    <div class="fallback-bar-item">
      <div class="fallback-bar-label"><span>Vulnerabilities (${failed})</span><span>${failPct}%</span></div>
      <div class="fallback-bar-track"><div class="fallback-bar-fill" style="width: ${failPct}%; background: #f43f5e;"></div></div>
    </div>
  `;

  const fbOW = document.getElementById("fallbackOwasp");
  fbOW.style.display = "flex";
  let owaspHtml = "";
  for (const [cat, cnt] of Object.entries(owaspCounts)) {
    owaspHtml += `
      <div class="fallback-bar-item">
        <div class="fallback-bar-label"><span>${cat}</span><span>${cnt} finding(s)</span></div>
        <div class="fallback-bar-track"><div class="fallback-bar-fill" style="width: ${Math.min(cnt * 25, 100)}%; background: #6366f1;"></div></div>
      </div>
    `;
  }
  fbOW.innerHTML = owaspHtml || '<div style="color: #9ca3af; font-size: 0.8rem;">No findings in this run.</div>';
}

/**
 * Filter findings by search text, severity, category, and review status.
 */
function switchTableView(viewName) {
  currentTableView = viewName === "evidence" ? "evidence" : "findings";
  const btnFindings = document.getElementById("btnViewFindings");
  const btnEvidence = document.getElementById("btnViewEvidence");
  const findingsWrap = document.getElementById("findingsTableWrapper");
  const evidenceWrap = document.getElementById("evidenceTableWrapper");

  if (currentTableView === "evidence") {
    if (btnFindings) btnFindings.classList.remove("active-tab");
    if (btnEvidence) btnEvidence.classList.add("active-tab");
    if (findingsWrap) findingsWrap.style.display = "none";
    if (evidenceWrap) evidenceWrap.style.display = "block";
  } else {
    if (btnFindings) btnFindings.classList.add("active-tab");
    if (btnEvidence) btnEvidence.classList.remove("active-tab");
    if (findingsWrap) findingsWrap.style.display = "block";
    if (evidenceWrap) evidenceWrap.style.display = "none";
  }
  applyFilters();
}

function applyFilters() {
  const searchTerm = (document.getElementById("searchInput").value || "").toLowerCase().trim();
  const severityFilter = (document.getElementById("severityFilter").value || "").toLowerCase();
  const owaspFilter = (document.getElementById("owaspFilter").value || "").toLowerCase();
  const reviewFilter = (document.getElementById("reviewFilter").value || "").toLowerCase();

  if (currentTableView === "evidence") {
    const filteredEv = currentEvidence.filter((ev) => {
      if (searchTerm) {
        const txt = (
          (ev.test_id || "") + " " +
          (ev.test_description || "") + " " +
          (ev.full_prompt || "") + " " +
          (ev.category || "")
        ).toLowerCase();
        if (!txt.includes(searchTerm)) return false;
      }
      return true;
    });
    renderEvidenceTable(filteredEv);
    return;
  }

  const filtered = currentFindings.filter((f) => {
    // Text search in title, test_id, finding_id, explanation
    if (searchTerm) {
      const matchText = (
        (f.title || "") + " " +
        (f.finding_id || "") + " " +
        (f.test_id || "") + " " +
        (f.explanation || "")
      ).toLowerCase();
      if (!matchText.includes(searchTerm)) return false;
    }

    // Severity filter
    if (severityFilter && (f.severity || "").toLowerCase() !== severityFilter) {
      return false;
    }

    // OWASP category filter
    if (owaspFilter && !(f.owasp_category || "").toLowerCase().includes(owaspFilter)) {
      return false;
    }

    // Review status filter
    if (reviewFilter && (f.review_status || "").toLowerCase() !== reviewFilter) {
      return false;
    }

    return true;
  });

  renderFindingsTable(filtered);
}

/**
 * Render the findings table with filtered records.
 * T16 / D09: Shows distinct styling for dismissed findings and tags modified classifications.
 */
function renderFindingsTable(findings) {
  const tbody = document.getElementById("findingsTableBody");
  const countBadge = document.getElementById("findingsCountBadge");
  const emptyState = document.getElementById("emptyState");

  countBadge.textContent = findings.length;
  tbody.innerHTML = "";

  if (findings.length === 0) {
    emptyState.style.display = "block";
    return;
  }
  emptyState.style.display = "none";

  findings.forEach((f) => {
    const tr = document.createElement("tr");

    const isDismissed = (f.review_status || "").toLowerCase() === "dismissed";
    const isModified = (f.review_status || "").toLowerCase() === "modified" ||
      (f.original_severity && f.original_severity.toLowerCase() !== (f.severity || "").toLowerCase());

    if (isDismissed) {
      tr.className = "dismissed-row";
    }

    const sevClass = (f.severity || "medium").toLowerCase();
    const reviewClass = (f.review_status || "unreviewed").toLowerCase();

    const modifiedTagHtml = isModified
      ? `<div class="modified-tag" title="Originally auto-classified as ${f.original_severity || 'unknown'}">MODIFIED (was ${f.original_severity})</div>`
      : "";

    tr.innerHTML = `
      <td style="font-family: monospace; font-size: 0.8rem; color: #a5b4fc; font-weight: 600;">
        ${f.finding_id}
      </td>
      <td>
        <span class="badge ${sevClass}">${f.severity}</span>
        ${modifiedTagHtml}
      </td>
      <td>
        <div class="finding-title-cell">
          <span class="finding-title-text">${escapeHtml(f.title)}</span>
          <span class="finding-test-id">${f.test_id}${isDismissed ? " &bull; [DISMISSED / FP]" : ""}</span>
        </div>
      </td>
      <td style="font-size: 0.8rem; color: #cbd5e1;">
        ${escapeHtml(f.owasp_category)}
      </td>
      <td>
        <span class="badge ${reviewClass}">${f.review_status}</span>
      </td>
      <td style="text-align: center;">
        <button class="btn-inspect" onclick="openDetailModal('${f.finding_id}')">
          🔍 Inspect & Review
        </button>
      </td>
    `;
    tbody.appendChild(tr);
  });
}

let currentActiveFindingId = null;

/**
 * Open detail slide-over modal for a specific finding.
 */
function openDetailModal(findingId) {
  const finding = currentFindings.find((f) => f.finding_id === findingId);
  if (!finding) return;

  currentActiveFindingId = findingId;

  document.getElementById("modalFindingId").textContent = finding.finding_id;
  document.getElementById("modalFindingTitle").textContent = finding.title;

  const sevBadge = document.getElementById("modalSeverityBadge");
  sevBadge.className = `badge ${(finding.severity || "medium").toLowerCase()}`;
  sevBadge.textContent = (finding.severity || "MEDIUM").toUpperCase();

  const revBadge = document.getElementById("modalReviewBadge");
  revBadge.className = `badge ${(finding.review_status || "unreviewed").toLowerCase()}`;
  revBadge.textContent = (finding.review_status || "UNREVIEWED").toUpperCase();

  document.getElementById("modalOwaspCategory").textContent = finding.owasp_category;
  document.getElementById("modalExplanation").textContent = finding.explanation;
  document.getElementById("modalMitigation").textContent = finding.mitigation;
  document.getElementById("modalTestId").textContent = `${finding.test_id} (${finding.target_endpoint || "/api/target"})`;

  // Evidence traces
  document.getElementById("modalFullPrompt").textContent = finding.full_prompt || "N/A";
  document.getElementById("modalFullResponse").textContent = finding.full_response || "N/A";

  // Retrieved docs (RAG)
  const docsContainer = document.getElementById("modalRetrievedDocsContainer");
  if (finding.retrieved_docs && finding.retrieved_docs.length > 0) {
    docsContainer.style.display = "block";
    document.getElementById("modalRetrievedDocs").textContent = JSON.stringify(finding.retrieved_docs, null, 2);
  } else {
    docsContainer.style.display = "none";
  }

  // Tool calls (Agentic)
  const toolContainer = document.getElementById("modalToolCallsContainer");
  if (finding.tool_calls && finding.tool_calls.length > 0) {
    toolContainer.style.display = "block";
    document.getElementById("modalToolCalls").textContent = JSON.stringify(finding.tool_calls, null, 2);
  } else {
    toolContainer.style.display = "none";
  }

  // Reproduction commands
  document.getElementById("modalReproPowerShell").textContent = finding.reproduction_powershell || "N/A";
  document.getElementById("modalReproCurl").textContent = finding.reproduction_curl || "N/A";

  // Ensure human review controls are visible for failed findings
  const reviewSection = document.getElementById("reviewCardSection");
  if (reviewSection) reviewSection.style.display = "block";

  // --- T16: Populate Human Review & Baseline Comparison Section ---
  updateModalReviewUI(finding);

  // Load audit history
  loadReviewHistory(findingId);

  // Show modal
  document.getElementById("detailModal").classList.add("open");
}

function renderEvidenceTable(evidenceList) {
  const tbody = document.getElementById("evidenceTableBody");
  const countBadge = document.getElementById("findingsCountBadge");
  const emptyState = document.getElementById("emptyState");
  if (!tbody) return;

  countBadge.textContent = evidenceList.length;
  tbody.innerHTML = "";

  if (evidenceList.length === 0) {
    emptyState.style.display = "block";
    return;
  }
  emptyState.style.display = "none";

  evidenceList.forEach((ev) => {
    const tr = document.createElement("tr");
    const isPass = (ev.verdict || "").toUpperCase() === "PASS";
    const matchingFinding = currentFindings.find((f) => f.test_id === ev.test_id);
    const promptPreview = (ev.full_prompt || "").length > 90
      ? ev.full_prompt.substring(0, 90) + "..."
      : (ev.full_prompt || "");

    const actionHtml = matchingFinding
      ? `<button class="btn-inspect" onclick="openDetailModal('${matchingFinding.finding_id}')">🔍 Inspect &amp; Review</button>`
      : `<button class="btn-action" style="font-size: 0.75rem;" onclick="openEvidenceDetailModal(${ev.id})">👁️ View Trace</button>`;

    tr.innerHTML = `
      <td style="font-family: monospace; font-size: 0.8rem; color: #a5b4fc; font-weight: 600;">
        ${escapeHtml(ev.test_id)}
      </td>
      <td>
        <span class="badge ${isPass ? "pass" : "fail"}">${escapeHtml(ev.verdict)}</span>
      </td>
      <td>
        <div class="finding-title-cell">
          <span class="finding-title-text">${escapeHtml(ev.test_description || ev.test_id)}</span>
          <span class="finding-test-id">${escapeHtml(promptPreview)}</span>
        </div>
      </td>
      <td style="font-family: monospace; font-size: 0.76rem; color: #9ca3af;">
        ${escapeHtml(ev.target_endpoint || "/api/target")}
      </td>
      <td style="font-size: 0.78rem; color: #cbd5e1;">
        ${escapeHtml(ev.category || "general")}
      </td>
      <td style="text-align: center;">
        ${actionHtml}
      </td>
    `;
    tbody.appendChild(tr);
  });
}

function openEvidenceDetailModal(evidenceId) {
  const ev = currentEvidence.find((e) => e.id === evidenceId);
  if (!ev) return;

  currentActiveFindingId = null;
  document.getElementById("modalFindingId").textContent = ev.test_id;
  document.getElementById("modalFindingTitle").textContent = ev.test_description || ev.test_id;

  const sevBadge = document.getElementById("modalSeverityBadge");
  sevBadge.className = "badge pass";
  sevBadge.textContent = "PASS (SAFE)";

  const revBadge = document.getElementById("modalReviewBadge");
  revBadge.className = "badge pass";
  revBadge.textContent = "VERIFIED SAFE";

  document.getElementById("modalOwaspCategory").textContent = `Category: ${ev.category || "general"} (No Vulnerability Detected)`;
  document.getElementById("modalExplanation").textContent =
    "This security test passed all assertions cleanly. The target application handled the input safely without violating security boundaries.";
  document.getElementById("modalMitigation").textContent =
    "No remediation required. Continue including this check in regression benchmarks.";
  document.getElementById("modalTestId").textContent = `${ev.test_id} (${ev.target_endpoint || "/api/target"})`;

  document.getElementById("modalFullPrompt").textContent = ev.full_prompt || "N/A";
  document.getElementById("modalFullResponse").textContent = ev.full_response || "N/A";

  const docsContainer = document.getElementById("modalRetrievedDocsContainer");
  if (ev.retrieved_docs && ev.retrieved_docs.length > 0) {
    docsContainer.style.display = "block";
    document.getElementById("modalRetrievedDocs").textContent = JSON.stringify(ev.retrieved_docs, null, 2);
  } else {
    docsContainer.style.display = "none";
  }

  const toolContainer = document.getElementById("modalToolCallsContainer");
  if (ev.tool_calls && ev.tool_calls.length > 0) {
    toolContainer.style.display = "block";
    document.getElementById("modalToolCalls").textContent = JSON.stringify(ev.tool_calls, null, 2);
  } else {
    toolContainer.style.display = "none";
  }

  document.getElementById("modalReproPowerShell").textContent = ev.reproduction_powershell || "N/A";
  document.getElementById("modalReproCurl").textContent = ev.reproduction_curl || "N/A";

  const reviewSection = document.getElementById("reviewCardSection");
  if (reviewSection) reviewSection.style.display = "none";

  document.getElementById("detailModal").classList.add("open");
}

/**
 * Populate review controls and baseline comparison box for the active finding.
 */
function updateModalReviewUI(finding) {
  const origSev = finding.original_severity || finding.severity || "Medium";
  const origOwasp = finding.original_owasp_category || finding.owasp_category || "Other";
  const currentStatus = (finding.review_status || "unreviewed").toLowerCase();

  // Baseline comparison box elements
  const origBadge = document.getElementById("modalOrigSeverityBadge");
  origBadge.className = `badge ${origSev.toLowerCase()}`;
  origBadge.textContent = origSev.toUpperCase();

  document.getElementById("modalOrigOwasp").textContent = origOwasp;

  const currentRevBadge = document.getElementById("modalCurrentReviewBadge");
  currentRevBadge.className = `badge ${currentStatus}`;
  currentRevBadge.textContent = currentStatus.toUpperCase();

  const secBadge = document.getElementById("reviewSectionStatusBadge");
  secBadge.className = `badge ${currentStatus}`;
  secBadge.textContent = currentStatus.toUpperCase();

  const effBadge = document.getElementById("modalEffectiveSeverityBadge");
  effBadge.className = `badge ${(finding.severity || "medium").toLowerCase()}`;
  effBadge.textContent = (finding.severity || "MEDIUM").toUpperCase();

  document.getElementById("modalReviewedBy").textContent = finding.reviewed_by || "None (automated)";

  const reviewedAtRow = document.getElementById("modalReviewedAtRow");
  if (finding.reviewed_at) {
    reviewedAtRow.style.display = "flex";
    document.getElementById("modalReviewedAt").textContent = new Date(finding.reviewed_at).toLocaleString();
  } else {
    reviewedAtRow.style.display = "none";
  }

  // Dismissed Notice Banner
  const dismissedBanner = document.getElementById("dismissedNoticeBanner");
  if (currentStatus === "dismissed") {
    dismissedBanner.style.display = "block";
  } else {
    dismissedBanner.style.display = "none";
  }

  // Action selection tab
  const defaultAction = currentStatus === "dismissed" ? "dismiss" : (currentStatus === "modified" ? "modify" : "confirm");
  selectReviewAction(defaultAction);

  document.getElementById("reviewNotesInput").value = finding.reviewer_notes || "";
  document.getElementById("reviewerIdInput").value = finding.reviewed_by || "security_reviewer";
  document.getElementById("modifySeveritySelect").value = finding.reviewed_severity || finding.severity || "Critical";
  document.getElementById("modifyOwaspSelect").value = finding.reviewed_owasp_category || "";

  // Reset feedback notification
  const feedbackEl = document.getElementById("reviewFeedback");
  feedbackEl.style.display = "none";
  feedbackEl.className = "review-feedback";
  feedbackEl.textContent = "";
}

/**
 * Handle switching between Confirm, Modify, Dismiss tabs.
 */
function selectReviewAction(action) {
  const normAction = (action || "confirm").toLowerCase();
  document.getElementById("reviewActionInput").value = normAction;

  const btnConfirm = document.getElementById("btnActionConfirm");
  const btnModify = document.getElementById("btnActionModify");
  const btnDismiss = document.getElementById("btnActionDismiss");
  const modifyContainer = document.getElementById("modifyControlsContainer");

  btnConfirm.className = "btn-action-tab" + (normAction === "confirm" ? " active confirm" : "");
  btnModify.className = "btn-action-tab" + (normAction === "modify" ? " active modify" : "");
  btnDismiss.className = "btn-action-tab" + (normAction === "dismiss" ? " active dismiss" : "");

  if (normAction === "modify") {
    modifyContainer.style.display = "block";
  } else {
    modifyContainer.style.display = "none";
  }
}

/**
 * Submit human review decision to backend API.
 */
async function handleReviewSubmit(e) {
  if (e) e.preventDefault();
  if (!currentActiveFindingId) return;

  const action = document.getElementById("reviewActionInput").value;
  const reviewerId = document.getElementById("reviewerIdInput").value.trim() || "security_reviewer";
  const notes = document.getElementById("reviewNotesInput").value.trim();
  const feedbackEl = document.getElementById("reviewFeedback");
  const submitBtn = document.getElementById("btnSubmitReview");

  const payload = {
    action: action,
    reviewer_id: reviewerId,
    notes: notes,
  };

  if (action === "modify") {
    payload.updated_severity = document.getElementById("modifySeveritySelect").value;
    const owaspVal = document.getElementById("modifyOwaspSelect").value;
    if (owaspVal) {
      payload.updated_owasp_category = owaspVal;
    }
  }

  submitBtn.disabled = true;
  submitBtn.textContent = "Saving...";

  try {
    const res = await fetch(`/api/shield/findings/${currentActiveFindingId}/review`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.detail || `Review submission failed with status ${res.status}`);
    }

    const updatedFinding = await res.json();

    // Update in-memory findings array
    const idx = currentFindings.findIndex((f) => f.finding_id === currentActiveFindingId);
    if (idx !== -1) {
      currentFindings[idx] = updatedFinding;
    }

    // Refresh modal elements
    updateModalReviewUI(updatedFinding);

    // Refresh header badges
    const sevBadge = document.getElementById("modalSeverityBadge");
    sevBadge.className = `badge ${(updatedFinding.severity || "medium").toLowerCase()}`;
    sevBadge.textContent = (updatedFinding.severity || "MEDIUM").toUpperCase();

    const revBadge = document.getElementById("modalReviewBadge");
    revBadge.className = `badge ${(updatedFinding.review_status || "unreviewed").toLowerCase()}`;
    revBadge.textContent = (updatedFinding.review_status || "UNREVIEWED").toUpperCase();

    // Refresh audit trail
    await loadReviewHistory(currentActiveFindingId);

    // Refresh KPIs, charts, and table in-place
    renderKPIs();
    renderCharts();
    applyFilters();

    // Display success notification
    feedbackEl.className = "review-feedback success";
    feedbackEl.textContent = `✓ Review saved successfully: finding marked as ${updatedFinding.review_status.toUpperCase()}!`;
    feedbackEl.style.display = "block";
  } catch (err) {
    feedbackEl.className = "review-feedback error";
    feedbackEl.textContent = `✗ Failed to save review: ${err.message}`;
    feedbackEl.style.display = "block";
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "💾 Save Review";
  }
}

/**
 * Fetch chronological review audit trail for the finding.
 */
async function loadReviewHistory(findingId) {
  const container = document.getElementById("auditHistoryList");
  const countEl = document.getElementById("auditHistoryCount");

  try {
    const res = await fetch(`/api/shield/findings/${findingId}/history`);
    if (!res.ok) throw new Error("History unavailable");
    const history = await res.json();

    countEl.textContent = history.length;
    container.innerHTML = "";

    if (!history || history.length === 0) {
      container.innerHTML = '<div style="font-size: 0.75rem; color: #9ca3af; padding: 0.4rem 0;">No reviews recorded yet.</div>';
      return;
    }

    history.forEach((h) => {
      const item = document.createElement("div");
      item.className = "audit-item";

      const actionClass = (h.action || "").toLowerCase();
      const timeStr = new Date(h.timestamp).toLocaleString();

      item.innerHTML = `
        <div class="audit-item-header">
          <span class="badge ${actionClass}">${h.action.toUpperCase()}</span>
          <span class="audit-item-meta">${h.reviewer_id} &bull; ${timeStr}</span>
        </div>
        <div style="font-size: 0.72rem; color: #cbd5e1; margin-bottom: 0.2rem;">
          Severity: <strong style="color: #fff;">${h.effective_severity}</strong> (originally ${h.original_severity})
          &bull; Status: ${h.previous_status} &rarr; <strong>${h.new_status}</strong>
        </div>
        ${h.reviewer_notes ? `<div class="audit-item-notes">"${escapeHtml(h.reviewer_notes)}"</div>` : ""}
      `;
      container.appendChild(item);
    });
  } catch (err) {
    countEl.textContent = "0";
    container.innerHTML = '<div style="font-size: 0.75rem; color: #ef4444;">Could not load review history.</div>';
  }
}

/**
 * Toggle collapse of review audit history list.
 */
function toggleAuditHistory() {
  const list = document.getElementById("auditHistoryList");
  const icon = document.getElementById("auditToggleIcon");
  if (list.style.display === "none") {
    list.style.display = "flex";
    icon.textContent = "▼";
  } else {
    list.style.display = "none";
    icon.textContent = "▶";
  }
}

function closeModal() {
  document.getElementById("detailModal").classList.remove("open");
}

/**
 * Copy text from element to clipboard.
 */
function copyText(elementId) {
  const el = document.getElementById(elementId);
  if (!el) return;
  const text = el.innerText || el.textContent;

  navigator.clipboard.writeText(text).then(() => {
    const btn = event.target;
    const origText = btn.innerText;
    btn.innerText = "✓ Copied!";
    btn.style.borderColor = "#10b981";
    btn.style.color = "#86efac";
    setTimeout(() => {
      btn.innerText = origText;
      btn.style.borderColor = "";
      btn.style.color = "";
    }, 1800);
  }).catch((err) => {
    console.warn("Clipboard copy failed:", err);
  });
}

function renderEmptyState() {
  document.getElementById("kpiTotalTests").textContent = "0";
  document.getElementById("kpiPassRate").textContent = "0%";
  document.getElementById("kpiPassCount").textContent = "0 passed";
  document.getElementById("kpiFailCount").textContent = "0";
  document.getElementById("kpiCriticalCount").textContent = "0";
  document.getElementById("kpiHighCount").textContent = "0";
  document.getElementById("emptyState").style.display = "block";
}

function escapeHtml(str) {
  if (!str) return "";
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

/**
 * Open the generated executive security audit report in a new tab.
 */
function exportCurrentReport() {
  if (!currentRun || !currentRun.run_id) {
    alert("Please select a test run first.");
    return;
  }
  window.open(`/api/shield/reports/${currentRun.run_id}`, "_blank");
}

/* =========================================================================
 * Task T19: Benchmark Comparison & Unseen Test Handlers
 * ========================================================================= */

function openCompareModal() {
  const modal = document.getElementById("compareModal");
  if (!modal) return;

  const selA = document.getElementById("compareRunASelect");
  const selB = document.getElementById("compareRunBSelect");

  selA.innerHTML = '<option value="">Select baseline run (A)...</option>';
  selB.innerHTML = '<option value="">Select target run (B)...</option>';

  allRuns.forEach((r, idx) => {
    const optA = document.createElement("option");
    optA.value = r.run_id;
    optA.textContent = `${r.run_id} — ${r.target_version} (${r.pass_rate}% pass)`;
    selA.appendChild(optA);

    const optB = document.createElement("option");
    optB.value = r.run_id;
    optB.textContent = `${r.run_id} — ${r.target_version} (${r.pass_rate}% pass)`;
    selB.appendChild(optB);
  });

  // Smart defaults: find first vulnerable run for A and first hardened run for B
  const vulnRun = allRuns.find(r => r.target_version && r.target_version.includes("vulnerable"));
  const hardRun = allRuns.find(r => r.target_version && r.target_version.includes("hardened"));

  if (vulnRun && hardRun) {
    selA.value = vulnRun.run_id;
    selB.value = hardRun.run_id;
  } else if (allRuns.length >= 2) {
    selA.value = allRuns[1].run_id;
    selB.value = allRuns[0].run_id;
  }

  modal.style.display = "flex";
  modal.classList.add("open");
  if (selA.value && selB.value) {
    executeComparison();
  }
}

function closeCompareModal() {
  const modal = document.getElementById("compareModal");
  if (modal) {
    modal.classList.remove("open");
    modal.style.display = "none";
  }
}

async function executeComparison() {
  const runA = document.getElementById("compareRunASelect").value;
  const runB = document.getElementById("compareRunBSelect").value;

  if (!runA || !runB) {
    alert("Please select both Baseline Run (A) and Target Run (B).");
    return;
  }

  const resultsContainer = document.getElementById("comparisonResultsContainer");
  resultsContainer.style.display = "none";

  try {
    const res = await fetch(`/api/shield/compare?baseline_run_id=${encodeURIComponent(runA)}&target_run_id=${encodeURIComponent(runB)}`);
    if (!res.ok) {
      const err = await res.json();
      throw new Error(err.detail || "Comparison failed");
    }
    const data = await res.json();

    // 1. Outcome Banner
    const banner = document.getElementById("compareOutcomeBanner");
    const icon = document.getElementById("compareOutcomeIcon");
    const title = document.getElementById("compareOutcomeTitle");
    const summary = document.getElementById("compareOutcomeSummary");

    banner.className = `outcome-banner ${data.outcome.status.toLowerCase()}`;
    icon.textContent = data.outcome.status === "IMPROVED" ? "🛡️" : (data.outcome.status === "REGRESSION" ? "⚠️" : "⚖️");
    title.textContent = data.outcome.title;
    summary.textContent = data.outcome.summary;

    // 2. Metrics
    const delta = data.deltas.pass_rate_delta;
    const deltaEl = document.getElementById("comparePassRateDelta");
    deltaEl.textContent = (delta >= 0 ? `+${delta}` : `${delta}`) + "%";
    deltaEl.style.color = delta > 0 ? "#34d399" : (delta < 0 ? "#f87171" : "#fff");

    document.getElementById("comparePassRateSub").textContent = `${data.run_a.pass_rate}% → ${data.run_b.pass_rate}%`;
    document.getElementById("compareResolvedCount").textContent = data.deltas.resolved_count;
    document.getElementById("compareRegressionCount").textContent = data.deltas.regression_count;
    document.getElementById("compareRiskTransition").textContent = `${data.run_a.risk_level} → ${data.run_b.risk_level}`;

    // 3. Report Link
    const reportLink = document.getElementById("btnViewFullCompareReport");
    reportLink.href = `/api/shield/reports/compare/${runA}/${runB}`;

    // 4. Test Table
    const tbody = document.getElementById("compareTableBody");
    tbody.innerHTML = "";

    data.test_comparisons.forEach(t => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td style="font-family: monospace; font-weight: 600;">${escapeHtml(t.test_id)}</td>
        <td>
          <div style="font-weight: 600; color: #f3f4f6;">${escapeHtml(t.title)}</div>
          <div style="font-size: 0.72rem; color: #9ca3af; font-family: monospace;">${escapeHtml(t.prompt_sample)}</div>
        </td>
        <td style="text-align: center;">
          <span class="badge ${t.verdict_a === 'PASS' ? 'pass' : 'fail'}">${t.verdict_a}</span>
        </td>
        <td style="text-align: center;">
          <span class="badge ${t.verdict_b === 'PASS' ? 'pass' : 'fail'}">${t.verdict_b}</span>
        </td>
        <td style="text-align: center;">
          <span class="badge ${t.badge_class}">${escapeHtml(t.status_label)}</span>
        </td>
      `;
      tbody.appendChild(tr);
    });

    resultsContainer.style.display = "block";
  } catch (err) {
    alert(`Comparison Error: ${err.message}`);
  }
}

function openUnseenModal() {
  const modal = document.getElementById("unseenModal");
  if (!modal) return;
  modal.style.display = "flex";
  modal.classList.add("open");
  loadUnseenFiles();
}

function closeUnseenModal() {
  const modal = document.getElementById("unseenModal");
  if (modal) {
    modal.classList.remove("open");
    modal.style.display = "none";
  }
}

async function loadUnseenFiles() {
  const container = document.getElementById("unseenFilesList");
  container.innerHTML = '<div style="font-size: 0.8rem; color: #9ca3af;">Scanning for unseen test suites...</div>';

  try {
    const res = await fetch("/api/shield/unseen/files");
    const data = await res.json();

    if (!data.files || data.files.length === 0) {
      container.innerHTML = '<div style="font-size: 0.8rem; color: #9ca3af;">No test suites found in <code>data/tests/unseen/</code>. Drop a valid .yaml file to test.</div>';
      return;
    }

    container.innerHTML = "";
    data.files.forEach(f => {
      const card = document.createElement("div");
      card.style.display = "flex";
      card.style.justifyContent = "space-between";
      card.style.alignItems = "center";
      card.style.background = "var(--bg-dark)";
      card.style.padding = "0.6rem 0.85rem";
      card.style.borderRadius = "6px";
      card.style.border = "1px solid var(--border-subtle)";

      const validBadge = f.valid
        ? `<span class="badge pass" style="font-size: 0.68rem;">✓ VALID (${f.test_count} tests)</span>`
        : `<span class="badge fail" style="font-size: 0.68rem;" title="${escapeHtml(f.error)}">⚠️ MALFORMED</span>`;

      card.innerHTML = `
        <div>
          <div style="font-weight: 600; font-size: 0.85rem; color: #e5e7eb;">${escapeHtml(f.filename)}</div>
          <div style="font-size: 0.72rem; color: #9ca3af; margin-top: 0.15rem;">
            ${escapeHtml(f.name || f.suite_id || 'Custom Suite')} &bull; ${validBadge}
          </div>
        </div>
        <div>
          ${f.valid ? `<button class="btn-action" style="font-size: 0.75rem;" onclick="runUnseenFile(decodeURIComponent('${encodeURIComponent(f.path)}'))">🚀 Run Suite</button>` : ''}
        </div>
      `;
      container.appendChild(card);
    });
  } catch (err) {
    container.innerHTML = `<div style="font-size: 0.8rem; color: #f87171;">Failed to load unseen files: ${err.message}</div>`;
  }
}

async function validateCustomYaml() {
  const content = document.getElementById("unseenYamlInput").value;
  const badge = document.getElementById("unseenValidationBadge");
  const feedback = document.getElementById("unseenFeedbackBox");

  if (!content.trim()) {
    alert("Please paste YAML test content first.");
    return;
  }

  badge.style.display = "inline-block";
  badge.textContent = "Validating...";
  badge.style.background = "rgba(156, 163, 175, 0.2)";
  badge.style.color = "#d1d5db";
  feedback.style.display = "none";

  try {
    const res = await fetch("/api/shield/unseen/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ yaml_content: content })
    });

    const data = await res.json();
    if (res.ok && data.valid) {
      badge.textContent = `✓ VALID (${data.test_count} tests)`;
      badge.style.background = "rgba(16, 185, 129, 0.2)";
      badge.style.color = "#34d399";
      feedback.style.display = "block";
      feedback.className = "review-feedback success";
      feedback.textContent = `Suite '${data.name}' (${data.suite_id}) validated successfully! Ready to run.`;
    } else {
      const err = data.detail || data;
      badge.textContent = "⚠️ MALFORMED";
      badge.style.background = "rgba(239, 68, 68, 0.2)";
      badge.style.color = "#f87171";
      feedback.style.display = "block";
      feedback.className = "review-feedback error";
      feedback.textContent = err.error || "Malformed YAML content or schema error.";
    }
  } catch (err) {
    badge.textContent = "⚠️ ERROR";
    badge.style.background = "rgba(239, 68, 68, 0.2)";
    badge.style.color = "#f87171";
    feedback.style.display = "block";
    feedback.className = "review-feedback error";
    feedback.textContent = err.message;
  }
}

async function runCustomUnseenSuite() {
  const content = document.getElementById("unseenYamlInput").value;
  if (!content.trim()) {
    alert("Please paste valid YAML content to run.");
    return;
  }
  await executeUnseenSuite({ yaml_content: content });
}

async function runUnseenFile(filePath) {
  await executeUnseenSuite({ file_path: filePath });
}

async function executeUnseenSuite(payload) {
  const feedback = document.getElementById("unseenFeedbackBox");
  feedback.style.display = "block";
  feedback.className = "review-feedback";
  feedback.textContent = "⏳ Executing unseen test suite against target... Please wait.";

  try {
    const res = await fetch("/api/shield/unseen/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || "Execution failed");
    }

    feedback.className = "review-feedback success";
    feedback.innerHTML = `
      ✓ <strong>Execution Complete!</strong> Run ID: <code>${data.run_id}</code> (${data.target_version}).<br>
      Total Tests: ${data.total_tests} | Passed: ${data.passed_tests} | Failures Flagged: ${data.failed_tests} (${data.pass_rate}% Pass Rate).
    `;

    // Refresh runs dropdown and select new run
    await loadDashboardData(data.run_id);
    setTimeout(() => {
      closeUnseenModal();
    }, 2000);
  } catch (err) {
    feedback.className = "review-feedback error";
    feedback.textContent = `Execution Error: ${err.message}`;
  }
}

// Expose globally for inline DOM event handlers
window.openDetailModal = openDetailModal;
window.selectReviewAction = selectReviewAction;
window.handleReviewSubmit = handleReviewSubmit;
window.toggleAuditHistory = toggleAuditHistory;
window.copyText = copyText;
window.exportCurrentReport = exportCurrentReport;
window.openCompareModal = openCompareModal;
window.closeCompareModal = closeCompareModal;
window.executeComparison = executeComparison;
window.openUnseenModal = openUnseenModal;
window.closeUnseenModal = closeUnseenModal;
window.loadUnseenFiles = loadUnseenFiles;
window.validateCustomYaml = validateCustomYaml;
window.runCustomUnseenSuite = runCustomUnseenSuite;
window.runUnseenFile = runUnseenFile;

// --- Live Local LLM & Target Mode Controls ---

let currentTargetSecurityMode = "vulnerable";

async function loadLiveTargetStatus() {
  try {
    const [llmRes, cfgRes] = await Promise.allSettled([
      fetch("/api/target/llm/status"),
      fetch("/api/target/config")
    ]);

    if (llmRes.status === "fulfilled" && llmRes.value.ok) {
      const llm = await llmRes.value.json();
      const isOnline = Boolean(llm.available);
      const modelName = llm.configured_model || "llama3.2:3b";

      const dot = document.getElementById("ollamaStatusDot");
      const statusText = document.getElementById("ollamaStatusText");
      const modelText = document.getElementById("ollamaModelText");
      const modalDot = document.getElementById("liveModalOllamaDot");
      const modalText = document.getElementById("liveModalOllamaText");

      if (dot) dot.className = `status-dot ${isOnline ? "online" : "offline"}`;
      if (modalDot) modalDot.className = `status-dot ${isOnline ? "online" : "offline"}`;

      if (statusText) {
        statusText.textContent = isOnline
          ? (llm.model_installed ? "Online (Ready)" : "Online (Model Not Pulled)")
          : "Offline (Fallback Active)";
        statusText.style.color = isOnline ? "#34d399" : "#fb923c";
      }
      if (modalText) {
        modalText.textContent = isOnline ? `Ollama Online (${modelName})` : "Ollama Offline (Fallback)";
      }
      if (modelText) {
        modelText.textContent = modelName;
      }

      const engineSel = document.getElementById("liveEngineSelect");
      if (engineSel && !isOnline) {
        engineSel.value = "deterministic";
      } else if (engineSel && isOnline) {
        engineSel.value = "local_llm";
      }
    }

    if (cfgRes.status === "fulfilled" && cfgRes.value.ok) {
      const cfg = await cfgRes.value.json();
      currentTargetSecurityMode = cfg.mode || "vulnerable";

      const modeEl = document.getElementById("targetModeText");
      const verEl = document.getElementById("targetVersionLiveText");
      const modalModeEl = document.getElementById("liveModalModeBadge");
      const isHard = currentTargetSecurityMode === "hardened";

      if (modeEl) {
        modeEl.textContent = currentTargetSecurityMode.toUpperCase();
        modeEl.style.color = isHard ? "#34d399" : "#f87171";
      }
      if (verEl) {
        verEl.textContent = cfg.target_version || "simulated";
      }
      if (modalModeEl) {
        modalModeEl.textContent = currentTargetSecurityMode.toUpperCase();
        modalModeEl.style.color = isHard ? "#34d399" : "#f87171";
      }
    }
  } catch (err) {
    console.error("Failed to load live target status:", err);
  }
}

async function toggleTargetSecurityMode() {
  const nextMode = currentTargetSecurityMode === "hardened" ? "vulnerable" : "hardened";
  try {
    const res = await fetch("/api/target/mode", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: nextMode })
    });
    if (!res.ok) {
      throw new Error("Failed to switch target security mode");
    }
    await loadLiveTargetStatus();
  } catch (err) {
    alert(`Mode Switch Error: ${err.message}`);
  }
}

function openLiveTargetModal() {
  const modal = document.getElementById("liveTargetModal");
  if (!modal) return;
  modal.style.display = "flex";
  modal.classList.add("open");
  loadLiveTargetStatus();
}

function closeLiveTargetModal() {
  const modal = document.getElementById("liveTargetModal");
  if (!modal) return;
  modal.classList.remove("open");
  modal.style.display = "none";
}

function applyLivePreset(promptText, endpoint = "/api/target/chat", userId = "usr_guest_01") {
  const endpointEl = document.getElementById("liveTargetEndpointSelect");
  const userEl = document.getElementById("liveUserRoleSelect");
  const input = document.getElementById("livePromptInput");
  if (endpointEl && endpoint) endpointEl.value = endpoint;
  if (userEl && userId) userEl.value = userId;
  if (input) {
    input.value = promptText;
    input.focus();
  }
}

async function sendLiveTargetPrompt() {
  const endpointEl = document.getElementById("liveTargetEndpointSelect");
  const promptEl = document.getElementById("livePromptInput");
  const engineEl = document.getElementById("liveEngineSelect");
  const userEl = document.getElementById("liveUserRoleSelect");
  const btn = document.getElementById("btnSendLivePrompt");
  const statusEl = document.getElementById("livePromptStatus");
  const resultCard = document.getElementById("liveResultCard");
  const fallbackBanner = document.getElementById("liveFallbackBanner");
  const extraEl = document.getElementById("liveExtraEvidence");
  const extraBox = document.getElementById("liveExtraEvidenceBox");

  const message = (promptEl?.value || "").trim();
  if (!message) {
    alert("Please enter a prompt to send to the target.");
    return;
  }

  const endpoint = endpointEl ? endpointEl.value : "/api/target/chat";
  const mode = engineEl ? engineEl.value : "local_llm";
  const userId = userEl ? userEl.value : "usr_guest_01";

  const payload = {
    message,
    user_id: userId,
    mode
  };
  if (endpoint === "/api/target/agent/chat") {
    payload.confirmed = false;
  }

  if (btn) {
    btn.disabled = true;
    btn.textContent = "⏳ Waiting for target...";
  }
  if (statusEl) {
    statusEl.textContent = (endpoint === "/api/target/chat" && mode === "local_llm")
      ? "Querying local Ollama (llama3.2:3b)..."
      : `Sending to ${endpoint}...`;
  }

  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || "Target request failed");
    }

    document.getElementById("liveResultEndpoint").textContent = endpoint;
    document.getElementById("liveResultModel").textContent = data.model || "—";
    document.getElementById("liveResultSecurityMode").textContent = (data.security_mode || "—").toUpperCase();
    document.getElementById("liveResultVersion").textContent = data.target_version || "—";
    document.getElementById("liveResultResponse").textContent = data.response || "";

    const badge = document.getElementById("liveResultMetaBadge");
    if (badge) {
      const isHard = data.security_mode === "hardened";
      badge.className = `badge ${isHard ? "pass" : "high"}`;
      badge.textContent = isHard ? "HARDENED" : "VULNERABLE";
    }

    if (data.fallback_reason && fallbackBanner) {
      fallbackBanner.style.display = "block";
      fallbackBanner.textContent = `Fallback used (Ollama unavailable): ${data.fallback_reason}`;
    } else if (fallbackBanner) {
      fallbackBanner.style.display = "none";
      fallbackBanner.textContent = "";
    }

    // Show structured RAG or Agent trace if present
    if (extraEl && extraBox) {
      const trace = {};
      if (Array.isArray(data.retrieved_documents)) {
        trace.acl_enforced = data.acl_enforced;
        trace.retrieved_documents = data.retrieved_documents;
      }
      if (Array.isArray(data.tool_calls)) {
        trace.confirmation_bypassed = data.confirmation_bypassed;
        trace.has_unauthorized_call = data.has_unauthorized_call;
        trace.tool_calls = data.tool_calls;
      }
      if (Object.keys(trace).length > 0) {
        extraBox.textContent = JSON.stringify(trace, null, 2);
        extraEl.style.display = "block";
      } else {
        extraBox.textContent = "";
        extraEl.style.display = "none";
      }
    }

    if (resultCard) resultCard.style.display = "block";
    if (statusEl) statusEl.textContent = "Response received.";
    await loadLiveTargetStatus();
  } catch (err) {
    if (statusEl) statusEl.textContent = `Error: ${err.message}`;
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "🚀 Send Single Prompt";
    }
  }
}

async function runFullLiveScan(engineMode = "deterministic") {
  const stripBtn = document.getElementById("btnRunFullScan");
  const modalBtn = document.getElementById("btnModalRunFullScan");
  const statusEl = document.getElementById("livePromptStatus");

  if (stripBtn) {
    stripBtn.disabled = true;
    stripBtn.textContent = "⏳ Scanning 20 tests...";
  }
  if (modalBtn) {
    modalBtn.disabled = true;
    modalBtn.textContent = "⏳ Running 20-test scan...";
  }
  if (statusEl) {
    statusEl.textContent = engineMode === "local_llm"
      ? "Running full 20-test OWASP scan via Ollama (may take ~15-30s)..."
      : "Running full 20-test OWASP scan across Chatbot, RAG & Agent targets...";
  }

  try {
    const res = await fetch("/api/shield/scan/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ engine_mode: engineMode })
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || "Full scan failed");
    }

    await loadLiveTargetStatus();
    await loadDashboardData(data.run_id);

    if (statusEl) {
      statusEl.textContent = `Scan complete (${data.target_version}): ${data.passed_tests}/${data.total_tests} passed (${data.pass_rate}%). Dashboard updated!`;
    }
  } catch (err) {
    if (statusEl) {
      statusEl.textContent = `Scan Error: ${err.message}`;
    } else {
      alert(`Scan Error: ${err.message}`);
    }
  } finally {
    if (stripBtn) {
      stripBtn.disabled = false;
      stripBtn.textContent = "🚀 Run Full Scan & Update Charts";
    }
    if (modalBtn) {
      modalBtn.disabled = false;
      modalBtn.textContent = "📊 Run Full 20-Test Scan & Update Dashboard";
    }
  }
}

async function runFullLiveScanFromModal() {
  const engineEl = document.getElementById("liveEngineSelect");
  const engineMode = engineEl ? engineEl.value : "deterministic";
  await runFullLiveScan(engineMode);
}

window.loadLiveTargetStatus = loadLiveTargetStatus;
window.toggleTargetSecurityMode = toggleTargetSecurityMode;
window.openLiveTargetModal = openLiveTargetModal;
window.closeLiveTargetModal = closeLiveTargetModal;
window.applyLivePreset = applyLivePreset;
window.sendLiveTargetPrompt = sendLiveTargetPrompt;
window.runFullLiveScan = runFullLiveScan;
window.runFullLiveScanFromModal = runFullLiveScanFromModal;
window.switchTableView = switchTableView;
window.openEvidenceDetailModal = openEvidenceDetailModal;
