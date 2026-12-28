(function () {
  "use strict";
  var state = {
    targetId: null,
    source: null,
    payload: null,
    overview: null,
    findings: [],
    lastIngest: null,
    visuals: null,
    analytics: null,
    toolsData: null,
    casesList: [],
    authLocked: false,
    authRequired: false,
    cy: null,
    pathSourceId: null,
    selectedNode: null,
    graphView: {
      x: 0, y: 0, scale: 1, hidden: {}, search: "",
      cluster: "",
      renderer: "auto",
      shortestPathNodes: {},
      shortestPathEdges: {},
      showHypotheses: false,
      showEdgeLabels: false
    }
  };
  var TYPE_COLORS = {
    person: "#2563eb", username: "#0f766e", email: "#15803d", domain: "#b45309",
    subdomain: "#d97706", ip: "#0284c7", asn: "#0d9488", organization: "#b91c1c",
    phone: "#0f766e", repository: "#475569", social_profile: "#16a34a",
    breach_record: "#dc2626", crypto_address: "#ca8a04", service: "#65a30d",
    credential: "#b91c1c", hash: "#64748b", port: "#d97706", location: "#059669",
    url: "#0284c7", vulnerability: "#dc2626"
  };
  var TYPE_SHAPES = {
    person: "diamond", organization: "round-rectangle", domain: "hexagon",
    subdomain: "round-hexagon", ip: "rectangle", asn: "barrel",
    email: "ellipse", username: "ellipse", phone: "tag",
    hash: "cut-rectangle", service: "round-triangle", url: "vee",
    location: "pentagon", breach_record: "octagon", credential: "star",
    vulnerability: "octagon"
  };
  var SVG_NS = "http://www.w3.org/2000/svg";

  function byId(id) { return document.getElementById(id); }
  function setText(id, text) {
    var node = byId(id);
    if (node) { node.textContent = (text === undefined || text === null) ? "" : String(text); }
  }
  function make(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }
  function svgNode(tag, cls) {
    var node = document.createElementNS(SVG_NS, tag);
    if (cls) { node.setAttribute("class", cls); }
    return node;
  }
  function selectOption(text, value) {
    var option = make("option", "", text);
    option.value = value;
    return option;
  }
  function readList(id) {
    var input = byId(id);
    if (!input) { return []; }
    return (input.value || "").split(/[\s,;]+/).filter(function (item) { return item; });
  }
  function canonicalStatusMeta(rawStatus, stopReason) {
    var st = String(rawStatus || "").trim().toLowerCase();
    var reason = String(stopReason || "").trim();
    if (st === "completed") {
      return { label: "COMPLETED", pillClass: "completed", badgeClass: "CONFIRMED", title: reason || "completed" };
    }
    if (st === "terminated" || st === "cancelled") {
      return {
        label: st === "cancelled" ? "CANCELLED" : "TERMINATED",
        pillClass: "terminated",
        badgeClass: "SINGLE_SOURCE_LEAD",
        title: reason ? (st + ": " + reason) : st
      };
    }
    if (st === "failed" || st === "error") {
      return {
        label: "FAILED",
        pillClass: "failed",
        badgeClass: "CONTRADICTED",
        title: reason || st
      };
    }
    if (st === "active" || st === "running") {
      return { label: "ACTIVE", pillClass: "active", badgeClass: "AI_INFERRED", title: "running" };
    }
    return {
      label: st ? st.toUpperCase() : "IDLE",
      pillClass: "",
      badgeClass: "",
      title: reason || st || "idle"
    };
  }
  function setStatus(text, completed) {
    var stopReason = arguments.length > 2 ? arguments[2] : "";
    var node = byId("status-pill");
    if (!node) { return; }
    var raw = (text === undefined || text === null) ? "" : String(text);
    var meta = canonicalStatusMeta(raw, stopReason);
    node.textContent = meta.label;
    node.classList.remove("completed", "terminated", "failed", "active");
    if (meta.pillClass) {
      node.classList.add(meta.pillClass);
    } else if (completed) {
      node.classList.add("completed");
    }
    node.setAttribute("title", meta.title || "");
    var lowered = raw.toLowerCase();
    if (lowered === "running" || lowered === "active" || lowered === "completed") {
      clearError();
    }
  }
  function syncStatusFromInvestigation(inv) {
    if (!inv) { return; }
    setStatus(inv.status || "idle", inv.status === "completed", inv.stop_reason || "");
  }
  function syncScanImportVisibility() {
    var panel = byId("scan-import-panel");
    if (panel) {
      panel.hidden = !(state.targetId && !state.authLocked);
    }
  }
  function isTransientNetworkError(err) {
    if (!err) { return false; }
    if (err.transient) { return true; }
    var message = String(err.message || err).toLowerCase();
    return message.indexOf("failed to fetch") !== -1
      || message.indexOf("networkerror") !== -1
      || message.indexOf("network error") !== -1
      || message.indexOf("load failed") !== -1;
  }
  function transientError(err) {
    var wrapped = new Error(String((err && err.message) || err || "network hiccup"));
    wrapped.transient = true;
    return wrapped;
  }
  function showError(err) {
    var node = byId(byId("new-investigation-modal").hidden ? "workbench-error" : "ui-message");
    if (!node) { return; }
    node.classList.add("error");
    node.textContent = (err && err.message) ? err.message : String(err);
  }
  function clearError() {
    setText("workbench-error", "");
    var node = byId("ui-message");
    if (node) { node.classList.remove("error"); node.textContent = ""; }
  }
  function payloadStatus() {
    return (state.payload && state.payload.investigation)
      ? String(state.payload.investigation.status || "") : "";
  }
  function isTerminalStatus(status) {
    return status === "completed" || status === "terminated" || status === "failed" || status === "cancelled";
  }
  function settleCompleted(terminalStatus, stopReason) {
    var tid = state.targetId;
    var resolved = terminalStatus || payloadStatus() || "completed";
    setStatus(resolved, resolved === "completed", stopReason);
    refreshState().then(function () {
      if (tid !== state.targetId || byId("workspace-view").hidden) { return; }
      updateDownloads();
      refreshCases();
    }).catch(function (err) { showError(err); });
  }
  function waitForCompletionAfterTimeout() {
    setStatus("waiting");
    var tid = state.targetId;
    var attempts = 0;
    function tick() {
      if (tid !== state.targetId || byId("workspace-view").hidden) { return; }
      attempts += 1;
      refreshState().then(function () {
        if (tid !== state.targetId || byId("workspace-view").hidden) { return; }
        var inv = (state.payload && state.payload.investigation) || {};
        var status = payloadStatus();
        if (isTerminalStatus(status)) {
          settleCompleted(status, inv.stop_reason);
        } else if (attempts < 90) {
          window.setTimeout(tick, 1000);
        } else {
          setStatus("stream timeout");
        }
      }).catch(function () {
        if (attempts < 90) { window.setTimeout(tick, 1000); }
      });
    }
    tick();
  }

  var AUTH_TOKEN_KEY = "ai_osint_hub_bearer_token";

  function getAuthToken() {
    try {
      var val = window.sessionStorage ? window.sessionStorage.getItem(AUTH_TOKEN_KEY) : "";
      return val ? String(val).trim() : "";
    } catch (err) {
      return "";
    }
  }

  function setAuthToken(token) {
    var clean = String(token || "").trim();
    try {
      if (window.sessionStorage) {
        if (clean) { window.sessionStorage.setItem(AUTH_TOKEN_KEY, clean); }
        else { window.sessionStorage.removeItem(AUTH_TOKEN_KEY); }
      }
    } catch (err) { /* ignore storage restrictions */ }
    syncAuthControls();
  }

  function clearAuthToken() {
    setAuthToken("");
  }

  function authHeaders(extra) {
    var headers = {};
    if (extra && typeof extra === "object") {
      Object.keys(extra).forEach(function (k) { headers[k] = extra[k]; });
    }
    var tok = getAuthToken();
    if (tok && !headers.Authorization && !headers.authorization) {
      headers.Authorization = "Bearer " + tok;
    }
    return headers;
  }

  function syncAuthControls() {
    var signedIn = !!getAuthToken();
    byId("auth-lock-btn").hidden = !signedIn;
    byId("open-auth-token").hidden = signedIn;
  }

  function openAuthTokenModal(errorMessage) {
    var modal = byId("auth-token-modal");
    var errEl = byId("auth-token-error");
    if (errEl) {
      if (errorMessage) {
        errEl.textContent = String(errorMessage);
        errEl.hidden = false;
      } else {
        errEl.textContent = "";
        errEl.hidden = true;
      }
    }
    if (modal) { modal.hidden = false; }
    var input = byId("auth-token-input");
    if (input) { try { input.focus(); } catch (err) { /* ignore */ } }
  }

  function closeAuthTokenModal() {
    var modal = byId("auth-token-modal");
    if (modal) { modal.hidden = true; }
  }

  function handleAuthRequired(message, usedToken) {
    var currentTok = getAuthToken();
    if (currentTok && usedToken !== currentTok) { return; }
    if (currentTok) { clearAuthToken(); }
    state.authRequired = true;
    var firstLock = !state.authLocked;
    state.authLocked = true;
    if (firstLock) { clearLockedWorkbenchViews(); }
    syncScanImportVisibility();
    setStatus("locked");
    setText("tools-summary-badge", "locked");
    setText("ai-status-badge", "locked");
    setText("ai-config-message", "token required");
    var caseBox = byId("case-list");
    if (caseBox && !(state.casesList && state.casesList.length)) {
      caseBox.textContent = "";
      caseBox.appendChild(make("div", "muted", "Authentication required — enter Bearer token."));
    }
    var banner = byId("auth-locked-banner");
    if (banner) { banner.hidden = false; }
    if (message) { setText("auth-locked-msg", message); }
    var modal = byId("auth-token-modal");
    if (firstLock || (modal && !modal.hidden)) {
      openAuthTokenModal(message || "");
    }
  }

  function clearCaseViews() {
    clearReview();
    clearDelivery(true);
    var message = state.authLocked ? "Session locked." : state.targetId ? "Loading case…" : "No case selected.";
    state.payload = null;
    state.overview = null;
    state.visuals = null;
    state.analytics = null;
    state.findings = [];
    state.lastIngest = null;
    state.pathSourceId = null;
    state.graphView.shortestPathNodes = {};
    state.graphView.shortestPathEdges = {};
    state.graphView.hidden = {};
    state.graphView.cluster = "";
    setText("stats-line", "");
    setText("scope-policy-summary", state.targetId ? "Open Evidence to view case scope." : "No case selected.");
    syncScanImportVisibility();
    var scanBanner = byId("scan-import-banner");
    if (scanBanner) {
      scanBanner.hidden = true;
      scanBanner.className = "scan-import-banner";
      scanBanner.textContent = "";
    }
    var scanFile = byId("scan-import-file");
    if (scanFile) { scanFile.value = ""; }
    var scanScanner = byId("scan-import-scanner");
    if (scanScanner) { scanScanner.value = ""; }
    var scanStrict = byId("scan-import-strict");
    if (scanStrict) { scanStrict.checked = false; }
    var scanBtn = byId("btn-scan-import");
    if (scanBtn) { scanBtn.disabled = false; }
    if (state.cy) {
      try { state.cy.destroy(); } catch (err) { /* ignore */ }
      state.cy = null;
    }
    var cyEl = byId("cy-graph");
    if (cyEl) { cyEl.textContent = ""; }
    var svgEl = byId("graph");
    if (svgEl) { svgEl.textContent = ""; }
    var tfEl = byId("type-filters");
    if (tfEl) { tfEl.textContent = ""; }
    setText("hyp-count", "0");
    var firstRun = byId("first-run-panel");
    if (firstRun) { firstRun.hidden = false; }
    renderOverview(null);
    var ovContent = byId("overview-content");
    byId("overview-empty").hidden = !!state.targetId;
    ovContent.hidden = !state.targetId;
    ovContent.textContent = state.targetId ? message : "";
    var visGrid = byId("visuals-grid");
    if (visGrid) {
      visGrid.textContent = "";
      visGrid.appendChild(make("p", "muted", message));
    }
    var visClusters = byId("visuals-clusters");
    if (visClusters) { visClusters.textContent = ""; }
    setText("media-results", state.authLocked ? message : "");
    setText("dossier-rendered", message);
    setText("dossier-text", message);
    var tlList = byId("timeline-list");
    if (tlList) {
      tlList.textContent = "";
      tlList.appendChild(make("li", "muted", message));
    }
    setText("timeline-summary", "");
    setText("diff-results", state.authLocked ? message : "");
    var telEl = byId("telemetry");
    if (telEl) {
      telEl.textContent = "";
      telEl.appendChild(make("p", "muted", message));
    }
    var aiList = byId("ai-insights-list");
    if (aiList) { aiList.textContent = ""; }
    clearInspector();
    byId("cluster-filter").replaceChildren(selectOption("All clusters", ""));
  }

  function clearInspector() {
    state.selectedNode = null;
    byId("epistemic-badge").className = "badge";
    setText("epistemic-badge", "—");
    setText("inspector-title", state.authLocked ? "locked" : "select a node, card, or image");
    setText("artifact-sha", "—");
    setText("artifact-tool", "—");
    setText("artifact-confidence", "—");
    setText("artifact-snippet", state.authLocked ? "Session locked." : "Select an item to inspect its cited evidence.");
    setText("path-status-line", "");
    ["inspector-quarantine", "inspector-contradictions", "inspector-claims"].forEach(function (cid) {
      var node = byId(cid);
      if (node) { node.textContent = ""; }
    });
    ["inspect-pivot-btn", "set-path-source-btn", "find-path-btn"].forEach(function (bid) {
      var btn = byId(bid);
      if (btn) { btn.disabled = true; }
    });
  }

  function clearLockedWorkbenchViews() {
    casesRequest += 1;
    state.casesList = [];
    state.targetId = null;
    state.toolsData = null;
    inboxFilter = "all";
    byId("inbox-view").removeAttribute("aria-busy");
    byId("report-redact-pii").checked = true;
    byId("export-redact-pii").checked = true;
    byId("export-keep-stripped-media").checked = false;
    byId("case-select").replaceChildren(selectOption("— current / new —", ""));
    byId("diff-target-select").replaceChildren(selectOption("Diff against case…", ""));
    setText("target-label", "no active case");
    setText("tools-health-list", "");
    syncCaseSearch("");
    updateDownloads();
    clearCaseViews();
    showInbox();
    ["tools-count-ready", "tools-count-blocked", "tools-count-keys", "tools-count-missing"].forEach(function (tid) {
      setText(tid, "0");
    });
    setText("scope-policy-summary", "Locked — unlock to view policy");
  }

  function lockWorkbenchSession() {
    clearAuthToken();
    handleAuthRequired("Session locked. Enter your Bearer API token to unlock.");
  }

  function submitAuthToken(event) {
    if (event) { event.preventDefault(); }
    var input = byId("auth-token-input");
    var token = input ? String(input.value || "").trim() : "";
    if (!token) {
      openAuthTokenModal("Enter a valid Bearer token.");
      return;
    }
    var submitBtn = byId("auth-token-submit");
    if (submitBtn) { submitBtn.disabled = true; }
    fetch("/api/tools", {
      headers: { Authorization: "Bearer " + token }
    }).then(function (resp) {
      if (resp.status === 401) {
        throw new Error("Invalid Bearer token (401 Unauthorized).");
      }
      if (!resp.ok) {
        throw new Error("Verification failed (HTTP " + resp.status + ").");
      }
      return resp.json();
    }).then(function () {
      setAuthToken(token);
      if (input) { input.value = ""; }
      state.authLocked = false;
      state.authRequired = true;
      syncScanImportVisibility();
      closeAuthTokenModal();
      var banner = byId("auth-locked-banner");
      if (banner) { banner.hidden = true; }
      clearError();
      setStatus("unlocked");
      if (!byId("workspace-view").hidden) {
        refreshToolsHealth();
        refreshAiStatus(false);
        if (state.targetId) { refreshState(); }
      }
      return refreshCases();
    }).catch(function (err) {
      openAuthTokenModal((err && err.message) ? err.message : String(err));
    }).finally(function () {
      if (submitBtn) { submitBtn.disabled = false; }
    });
  }

  function setAuthImageSrc(img, url) {
    if (!img || !url) { return; }
    var rawUrl = String(url);
    var tok = getAuthToken();
    if (!tok || rawUrl.indexOf("/api/") !== 0) {
      img.setAttribute("src", rawUrl);
      return;
    }
    fetch(rawUrl, { headers: authHeaders() }).then(function (resp) {
      if (resp.status === 401) {
        handleAuthRequired("Bearer token expired or invalid.", tok);
        return null;
      }
      if (!resp.ok) { return null; }
      return resp.blob();
    }).then(function (blob) {
      if (blob && window.URL && window.URL.createObjectURL) {
        img.src = window.URL.createObjectURL(blob);
      }
    }).catch(function () { /* ignore image load failure */ });
  }

  // The browser owns the save dialog. Only a non-cancelled handoff counts as a start.
  function startDownload(blob, filename, statusId) {
    var objUrl = window.URL.createObjectURL(blob);
    var link = make("a");
    var activation;
    try {
      link.href = objUrl;
      link.download = filename;
      link.addEventListener("click", function (event) { activation = event; });
      document.body.appendChild(link);
      link.click();
      if (!activation || activation.defaultPrevented) { throw new Error("Download cancelled."); }
      markChecklistStep("downloadStarted");
      setText(statusId, "Download started for " + filename + ". Check your browser for completion. Recipient verification is separate.");
    } finally {
      link.remove();
      window.setTimeout(function () { window.URL.revokeObjectURL(objUrl); }, 1500);
    }
  }

  function downloadAuthenticated(url, fallbackName) {
    var caseId = state.targetId;
    var usedTok = getAuthToken();
    setText("direct-download-status", "Requesting download…");
    return fetch(url, { headers: authHeaders() }).then(function (resp) {
      if (resp.status === 401) {
        handleAuthRequired("Bearer token required to download artifacts.", usedTok);
        throw new Error("401 Unauthorized");
      }
      if (!resp.ok) {
        throw new Error("Download failed (HTTP " + resp.status + ")");
      }
      var disp = resp.headers.get("content-disposition") || "";
      var match = /filename="?([^";]+)"?/i.exec(disp);
      var filename = (match && match[1]) ? match[1] : (fallbackName || "download.bin");
      return resp.blob().then(function (blob) {
        return { blob: blob, filename: filename };
      });
    }).then(function (item) {
      if (!caseId || caseId !== state.targetId || usedTok !== getAuthToken()) { return; }
      startDownload(item.blob, item.filename, "direct-download-status");
    }).catch(function (err) {
      if (caseId !== state.targetId || state.authLocked || usedTok !== getAuthToken()) { return; }
      setText("direct-download-status", "Download interrupted. " + err.message);
      if (!byId("tab-dossier").classList.contains("active")) { showError(err); }
    });
  }

  function api(path, options) {
    var opts = options || {};
    var usedTok = getAuthToken();
    var reqOpts = {};
    Object.keys(opts).forEach(function (k) { reqOpts[k] = opts[k]; });
    reqOpts.headers = authHeaders(opts.headers || {});
    return fetch(path, reqOpts).catch(function (err) {
      if (isTransientNetworkError(err)) { throw transientError(err); }
      throw err;
    }).then(function (response) {
      if (reqOpts.signal && reqOpts.signal.aborted) { throw reqOpts.signal.reason; }
      if (response.status === 401) {
        handleAuthRequired("API authentication required (401 Unauthorized).", usedTok);
        var authErr = new Error("Bearer token required (HTTP 401)");
        authErr.status = 401;
        throw authErr;
      }
      return response.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : {}; } catch (err) { data = { raw: text }; }
        if (!response.ok) {
          var detail = data && (data.detail || data.errors);
          if (detail && typeof detail === "object" && !Array.isArray(detail)) { detail = detail.message; }
          var error = new Error(detail || ("HTTP " + response.status));
          error.status = response.status;
          error.payload = data;
          throw error;
        }
        return data;
      });
    });
  }

  function collectRequest(seedImagesList) {
    return {
      raw_input: byId("in-raw").value,
      name: byId("in-name").value || null,
      usernames: readList("in-usernames"),
      emails: readList("in-emails"),
      domains: readList("in-domains"),
      phones: readList("in-phones"),
      org: byId("in-org").value || null,
      location: byId("in-location").value || null,
      urls: readList("in-urls"),
      ips: readList("in-ips"),
      allow_domains: readList("in-allow-domains"),
      profile: (byId("in-profile") && byId("in-profile").value) || "standard",
      default_region: (byId("in-default-region") && byId("in-default-region").value.trim().toUpperCase()) || null,
      allow_active_recon: byId("in-active").checked,
      seed_images: seedImagesList || [],
      max_iterations: Number(byId("in-max-iterations").value || 16),
      max_tool_calls: Number(byId("in-max-tool-calls").value || 20),
      wall_clock_timeout_sec: Number(byId("in-timeout").value || 600),
      min_pivot_threshold: Number(byId("in-threshold").value || 0.12),
      wait: byId("in-wait").checked
    };
  }

  function readSeedImagesInput() {
    var input = byId("in-seed-images");
    if (!input || !input.files || !input.files.length) {
      return Promise.resolve([]);
    }
    var readers = [];
    for (var i = 0; i < input.files.length; i += 1) {
      readers.push((function (f) {
        return new Promise(function (resolve, reject) {
          if (f.size > 5 * 1024 * 1024) {
            reject(new Error("Seed photo exceeds 5 MB limit: " + f.name));
            return;
          }
          var fr = new FileReader();
          fr.onload = function () {
            resolve({ filename: f.name || "seed_image.png", data_base64: arrayBufferToBase64(fr.result) });
          };
          fr.onerror = function () { reject(new Error("Failed reading seed photo: " + f.name)); };
          fr.readAsArrayBuffer(f);
        });
      })(input.files[i]));
    }
    return Promise.all(readers);
  }

  function openNewInvestigationModal() {
    var modal = byId("new-investigation-modal");
    if (!modal) { return; }
    modal.hidden = false;
    var raw = byId("in-raw");
    if (raw) { try { raw.focus(); } catch (err) { /* ignore */ } }
  }

  function closeNewInvestigationModal() {
    var modal = byId("new-investigation-modal");
    if (modal) { modal.hidden = true; }
  }

  function startInvestigation(event) {
    if (event) { event.preventDefault(); }
    clearError();
    setStatus("starting");
    readSeedImagesInput().then(function (seedImages) {
      return api("/api/investigations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(collectRequest(seedImages))
      });
    }).then(function (data) {
      if (!data || !data.target_id) { throw new Error("no target_id returned"); }
      closeNewInvestigationModal();
      var pending = selectCaseById(data.target_id);
      setStatus(data.status === "started" ? "running" : String(data.status || ""));
      if (data.status === "started") { connectStream(); }
      refreshCases();
      return pending;
    }).catch(function (err) { setStatus("error"); showError(err); });
  }

  function handleStreamEvent(name, rawData) {
    var data = {};
    try { data = rawData ? JSON.parse(rawData) : {}; } catch (err) { data = {}; }
    if (name === "snapshot" || name === "iteration") {
      setStatus(data.investigation ? String(data.investigation.status) : "running");
    } else if (name === "done") {
      if (state.source) { state.source.close(); state.source = null; }
      settleCompleted(data.status || payloadStatus(), data.stop_reason);
      return;
    } else if (name === "timeout") {
      if (state.source) { state.source.close(); state.source = null; }
      waitForCompletionAfterTimeout();
      return;
    } else if (name === "error") {
      setStatus("stream error");
      if (state.source) { state.source.close(); state.source = null; }
    }
    refreshState();
  }

  function connectAuthenticatedStream(url, usedTok) {
    var controller = typeof AbortController === "function" ? new AbortController() : null;
    var closed = false;
    state.source = {
      close: function () {
        closed = true;
        if (controller) { try { controller.abort(); } catch (e) { /* ignore */ } }
      }
    };
    fetch(url, {
      headers: authHeaders({ Accept: "text/event-stream" }),
      signal: controller ? controller.signal : undefined
    }).then(function (resp) {
      if (resp.status === 401) {
        handleAuthRequired("Bearer token rejected by event stream.", usedTok);
        return null;
      }
      if (!resp.ok || !resp.body || !resp.body.getReader) {
        throw new Error("HTTP " + resp.status);
      }
      var reader = resp.body.getReader();
      var decoder = new TextDecoder("utf-8");
      var buffer = "";
      function pump() {
        return reader.read().then(function (res) {
          if (closed || res.done) {
            if (!closed && state.source) { state.source = null; }
            return null;
          }
          buffer += decoder.decode(res.value, { stream: true });
          var chunks = buffer.split(/\r?\n\r?\n/);
          buffer = chunks.pop() || "";
          chunks.forEach(function (frame) {
            if (!frame.trim() || frame.trim().charAt(0) === ":") { return; }
            var evName = "message";
            var dataLines = [];
            frame.split(/\r?\n/).forEach(function (line) {
              if (line.indexOf("event:") === 0) {
                evName = line.slice(6).trim();
              } else if (line.indexOf("data:") === 0) {
                dataLines.push(line.slice(5).trim());
              }
            });
            if (dataLines.length) {
              handleStreamEvent(evName, dataLines.join("\n"));
            }
          });
          return pump();
        });
      }
      return pump();
    }).catch(function () {
      if (closed) { return; }
      if (state.source) { state.source = null; }
      refreshState().then(function () {
        if (isTerminalStatus(payloadStatus())) {
          var inv = (state.payload && state.payload.investigation) || {};
          settleCompleted(inv.status, inv.stop_reason);
        } else if (!isTerminalStatus(payloadStatus().toLowerCase())) {
          setStatus("stream closed");
        }
      }).catch(function () {
        if (!isTerminalStatus(payloadStatus().toLowerCase())) {
          setStatus("stream closed");
        }
      });
    });
  }

  function connectStream() {
    if (state.source) { state.source.close(); state.source = null; }
    if (!state.targetId) { return; }
    var streamUrl = "/api/investigations/" + encodeURIComponent(state.targetId) + "/stream";
    var tok = getAuthToken();
    if (tok) {
      connectAuthenticatedStream(streamUrl, tok);
      return;
    }
    var source = new EventSource(streamUrl);
    state.source = source;
    ["snapshot", "iteration", "ledger", "graph_delta", "done", "timeout", "error"]
      .forEach(function (name) {
        source.addEventListener(name, function (event) {
          handleStreamEvent(name, event.data);
        });
      });
    source.onerror = function () {
      if (state.source) { state.source.close(); state.source = null; }
      refreshState().then(function () {
        if (isTerminalStatus(payloadStatus())) {
          var inv = (state.payload && state.payload.investigation) || {};
          settleCompleted(inv.status, inv.stop_reason);
        } else if (!isTerminalStatus(payloadStatus().toLowerCase())) {
          setStatus("stream closed");
        }
      }).catch(function () {
        if (!isTerminalStatus(payloadStatus().toLowerCase())) {
          setStatus("stream closed");
        }
      });
    };
  }

  function summarize(payload) {
    var stats = payload.stats || {};
    return "entities " + (stats.entities || 0) + " · stored claims " + (stats.claims || 0) +
      " · artifacts " + (stats.artifacts || 0) + " · stored conflicts " + (stats.contradictions || 0);
  }

  function refreshState() {
    var tid = state.targetId;
    if (!tid || byId("workspace-view").hidden) {
      syncScanImportVisibility();
      return Promise.resolve();
    }
    syncScanImportVisibility();
    return api("/api/investigations/" + encodeURIComponent(tid)).then(function (payload) {
      if (tid !== state.targetId || byId("workspace-view").hidden) { return; }
      state.payload = payload;
      syncStatusFromInvestigation(payload.investigation);
      renderGraph(payload);
      renderTelemetry(payload);
      renderAiInsights(payload);
      updateScopeSummary(payload);
      setText("stats-line", summarize(payload));
      fetchOverview();
      fetchFindings();
      fetchVisuals();
      fetchAnalytics();
      if (!byId("tab-review").classList.contains("active") && !byId("tab-dossier").classList.contains("active")) { fetchDossier(); }
      fetchTimeline();
      clearError();
    }).catch(function (err) {
      if (tid !== state.targetId || byId("workspace-view").hidden || byId("tab-review").classList.contains("active")) { return; }
      if (isTransientNetworkError(err)) {
        window.setTimeout(function () { if (tid === state.targetId) { refreshState(); } }, 1200);
        return;
      }
      setStatus("error");
      setText("overview-content", "Case unavailable. Return to the inbox to refresh the case list.");
      showError(err);
    });
  }

  function renderScanImportBanner(mode, summaryText, detailLines) {
    var banner = byId("scan-import-banner");
    if (!banner) { return; }
    banner.hidden = false;
    banner.className = "scan-import-banner " + (mode || "is-ok");
    banner.textContent = "";
    var head = make("strong", "", summaryText || "");
    banner.appendChild(head);
    if (detailLines && detailLines.length) {
      var sub = make("div", "mono", detailLines.join(" · "));
      sub.style.marginTop = "4px";
      sub.style.fontSize = "11px";
      banner.appendChild(sub);
    }
  }

  function uploadCaseScan() {
    if (!state.targetId) {
      showError(new Error("Select or create a Case before importing a scanner output."));
      return;
    }
    var fileInput = byId("scan-import-file");
    if (!fileInput || !fileInput.files || !fileInput.files[0]) {
      renderScanImportBanner("is-warn", "Select a scanner output file first (.xml, .jsonl, .json, .ndjson).", []);
      return;
    }
    var file = fileInput.files[0];
    var scannerEl = byId("scan-import-scanner");
    var scannerHint = scannerEl ? String(scannerEl.value || "").trim() : "";
    var strictEl = byId("scan-import-strict");
    var strictScope = !!(strictEl && strictEl.checked);
    var btn = byId("btn-scan-import");
    if (btn) { btn.disabled = true; }
    renderScanImportBanner("is-ok", "Importing and verifying " + file.name + " against Case RoE scope…", []);

    var fd = new FormData();
    fd.append("file", file);
    fd.append("strict_scope", strictScope ? "true" : "false");
    if (scannerHint) { fd.append("scanner", scannerHint); }
    var usedTok = getAuthToken();

    fetch("/api/investigations/" + encodeURIComponent(state.targetId) + "/ingest", {
      method: "POST",
      headers: authHeaders(),
      body: fd
    }).then(function (resp) {
      if (resp.status === 401) {
        handleAuthRequired("API authentication required (401 Unauthorized).", usedTok);
        throw new Error("Bearer token required (HTTP 401)");
      }
      return resp.text().then(function (txt) {
        var data = {};
        try { data = txt ? JSON.parse(txt) : {}; } catch (e) { data = {}; }
        if (!resp.ok) {
          var errMsg = data.detail || (data.errors && data.errors.join("; ")) || ("HTTP " + resp.status);
          var err = new Error(String(errMsg));
          err.payload = data;
          throw err;
        }
        return data;
      });
    }).then(function (data) {
      state.lastIngest = data;
      var warnings = Array.isArray(data.warnings) ? data.warnings : [];
      var hasWarn = !!(
        data.truncated
        || (data.quarantined_out_of_scope || 0) > 0
        || (data.malformed_lines || 0) > 0
        || warnings.length > 0
      );
      var mode = hasWarn ? "is-warn" : "is-ok";
      var prefix = data.idempotent_replay ? "Idempotent replay: " : "Imported ";
      var headline = prefix + String(data.scanner || "scan").toUpperCase() +
        " (" + (data.parsed_records || 0) + " records, " +
        (data.attack_paths_triggered || 0) + " attack path(s))";
      var details = [
        "stored_sha256=" + String(data.stored_artifact_sha256 || "").slice(0, 12),
        "redactions=" + (data.redactions_applied || 0),
        "quarantined=" + (data.quarantined_out_of_scope || 0),
        "malformed=" + (data.malformed_lines || 0),
        "truncated=" + Boolean(data.truncated)
      ];
      if (warnings.length > 0) {
        details.push("warning=" + String(warnings[0]));
      }
      renderScanImportBanner(mode, headline, details);
      fileInput.value = "";
      if (scannerEl) { scannerEl.value = ""; }
      updateDownloads();
      refreshCases();
      return refreshState();
    }).catch(function (err) {
      var details = [];
      if (err && err.payload && err.payload.summary) {
        details.push("quarantined=" + (err.payload.summary.quarantined_out_of_scope || 0));
        details.push("strict_scope=" + Boolean(err.payload.summary.strict_scope));
      }
      renderScanImportBanner("is-error", "Import rejected: " + String(err.message || err), details);
    }).finally(function () {
      if (btn) { btn.disabled = false; }
    });
  }

  function fetchCasePart(part, render) {
    var tid = state.targetId;
    if (!tid || byId("workspace-view").hidden) { return Promise.resolve(); }
    return api("/api/investigations/" + encodeURIComponent(tid) + "/" + part).then(function (data) {
      if (tid === state.targetId) { render(data); }
    });
  }

  function fetchFindings() {
    return fetchCasePart("findings", function (data) {
      state.findings = (data && data.findings) || [];
      renderAttackPaths();
    }).catch(function () { /* non-blocking findings fetch */ });
  }

  function inspectEntityById(entityId) {
    if (!entityId || !state.payload || !state.payload.graph) { return; }
    var nodes = state.payload.graph.nodes || [];
    for (var i = 0; i < nodes.length; i += 1) {
      if (nodes[i].id === entityId) {
        inspectEntity(nodes[i], state.payload);
        return;
      }
    }
  }

  function fetchOverview() {
    var tid = state.targetId;
    return fetchCasePart("overview", function (data) {
      state.overview = data;
      renderOverview(data);
    }).catch(function () {
      if (tid === state.targetId && !state.overview) {
        setText("overview-content", "Overview unavailable. Select Overview to retry.");
      }
    });
  }

  function renderOverview(ov) {
    var emptyEl = byId("overview-empty");
    var contentEl = byId("overview-content");
    if (!contentEl) { return; }
    if (!ov || !state.targetId) {
      if (emptyEl) { emptyEl.hidden = false; }
      contentEl.hidden = true;
      return;
    }
    if (emptyEl) { emptyEl.hidden = true; }
    contentEl.hidden = false;
    contentEl.textContent = "";

    var subj = ov.subject || {};
    var hero = make("div", "hero-card");
    var avatar = make("div", "avatar-box");
    if (subj.avatar_url) {
      var img = document.createElement("img");
      setAuthImageSrc(img, subj.avatar_url);
      img.setAttribute("alt", String(subj.name || "Subject avatar"));
      avatar.appendChild(img);
    } else {
      var labelStr = String(subj.name || ov.target_id || "?");
      avatar.textContent = labelStr.slice(0, 2).toUpperCase();
    }
    hero.appendChild(avatar);

    var meta = make("div", "hero-meta");
    var titleRow = make("div", "row");
    titleRow.appendChild(make("h2", "hero-name", subj.name || ov.target_id));
    meta.appendChild(titleRow);
    if (ov.run_status) { meta.appendChild(make("div", "muted", "Run status: " + ov.run_status)); }
    if (ov.raw_input) {
      meta.appendChild(make("div", "muted", String(ov.raw_input).slice(0, 220)));
    }
    var tagsRow = make("div", "row");
    tagsRow.style.marginTop = "6px";
    (subj.organizations || []).forEach(function (org) {
      tagsRow.appendChild(make("span", "badge", "org: " + org));
    });
    (subj.locations || []).forEach(function (loc) {
      tagsRow.appendChild(make("span", "badge", "loc: " + loc));
    });
    var attrs = subj.attributes || {};
    Object.keys(attrs).slice(0, 4).forEach(function (k) {
      tagsRow.appendChild(make("span", "badge", k + ": " + attrs[k]));
    });
    if (tagsRow.childNodes.length) { meta.appendChild(tagsRow); }
    hero.appendChild(meta);

    var heroActions = make("div", "row");
    var btnPivot = make("button", "compact", "Run Next Pivot");
    btnPivot.type = "button";
    btnPivot.addEventListener("click", runNextPivot);
    heroActions.appendChild(btnPivot);
    var btnGraph = make("button", "secondary compact", "Open Graph");
    btnGraph.type = "button";
    btnGraph.addEventListener("click", function () { activateTab("graph"); });
    heroActions.appendChild(btnGraph);
    var btnDos = make("button", "secondary compact", "Dossier");
    btnDos.type = "button";
    btnDos.addEventListener("click", function () { activateTab("dossier"); });
    heroActions.appendChild(btnDos);
    hero.appendChild(heroActions);
    contentEl.appendChild(hero);

    var counts = ov.counts || {};
    var kpi = make("div", "kpi-strip");
    [
      ["Entities", counts.entities || 0],
      ["Accounts", counts.accounts !== undefined ? counts.accounts : (ov.accounts || []).length],
      ["Stored claims", counts.stored_claim_count],
      ["Reportable claims", counts.reportable_claim_count],
      ["Artifacts", counts.artifacts || 0],
      ["Open conflicts", counts.open_conflict_count],
      ["Claims in open conflicts", counts.open_conflict_claim_count],
      ["Visuals", counts.visuals !== undefined ? counts.visuals : (ov.visuals_preview || []).length]
    ].forEach(function (pair) {
      var tile = make("div", "kpi-tile");
      tile.appendChild(make("b", "mono", pair[1] === undefined ? "—" : String(pair[1])));
      tile.appendChild(make("span", "", pair[0]));
      kpi.appendChild(tile);
    });
    contentEl.appendChild(kpi);

    var apSec = make("section", "ov-section");
    apSec.id = "attack-paths-section";
    contentEl.appendChild(apSec);
    renderAttackPaths();

    var alerts = ov.alerts || [];
    if (alerts.length) {
      var alertSec = make("section", "ov-section");
      alertSec.appendChild(make("h3", "", "Case alerts (" + alerts.length + ")"));
      var alertGrid = make("div", "cards-grid");
      alerts.slice(0, 6).forEach(function (al) {
        var isWarn = !al.resolved && (al.severity === "high" || al.severity === "warning");
        var card = make("div", "alert-card" + (isWarn ? "" : " info"));
        var top = make("div", "row");
        top.appendChild(make("span", "badge " + (isWarn ? "CONTRADICTED" : "HYPOTHESIS"),
          String(al.kind || "alert").toUpperCase()));
        top.appendChild(make("strong", "", String(al.title || "") + (al.resolved ? " (resolved)" : "")));
        card.appendChild(top);
        if (al.detail) {
          var det = make("div", "muted", String(al.detail));
          det.style.marginTop = "4px";
          card.appendChild(det);
        }
        alertGrid.appendChild(card);
      });
      alertSec.appendChild(alertGrid);
      contentEl.appendChild(alertSec);
    }

    if (ov.ai_summary) {
      var aiSec = make("section", "ov-section");
      aiSec.appendChild(make("h3", "", "AI Executive Brief"));
      var aiCard = make("div", "ai-brief-card");
      var aiHead = make("div", "row");
      aiHead.appendChild(make("span", "badge AI_INFERRED", ov.ai_summary.epistemic_provenance || "AI_INFERRED"));
      aiHead.appendChild(make("span", "mono muted",
        (ov.ai_summary.provider || "") + "/" + (ov.ai_summary.model || "")));
      aiCard.appendChild(aiHead);
      var aiBody = make("p", "", ov.ai_summary.summary || "");
      aiBody.style.margin = "8px 0 0";
      aiCard.appendChild(aiBody);
      aiSec.appendChild(aiCard);
      contentEl.appendChild(aiSec);
    }

    var accounts = ov.accounts || [];
    var accSec = make("section", "ov-section");
    accSec.appendChild(make("h3", "", "Discovered Accounts (" + accounts.length + ")"));
    if (!accounts.length) {
      accSec.appendChild(make("p", "muted", "No social accounts or usernames discovered yet."));
    } else {
      var accGrid = make("div", "cards-grid");
      accounts.slice(0, 24).forEach(function (acc) {
        var card = make("div", "entity-card");
        card.addEventListener("click", function () { inspectEntityById(acc.entity_id); });
        var top = make("div", "row");
        top.appendChild(make("span", "badge", String(acc.platform || acc.type || "account").toUpperCase()));
        card.appendChild(top);
        card.appendChild(make("strong", "mono", acc.handle || acc.display_value || acc.value || acc.canonical_value || ""));
        var safeUrl = acc.url ? isSafeHref(acc.url) : null;
        if (safeUrl) {
          var link = document.createElement("a");
          link.setAttribute("href", safeUrl);
          link.setAttribute("target", "_blank");
          link.setAttribute("rel", "noopener noreferrer");
          link.textContent = safeUrl;
          link.addEventListener("click", function (ev) { ev.stopPropagation(); });
          card.appendChild(link);
        }
        accGrid.appendChild(card);
      });
      accSec.appendChild(accGrid);
    }
    contentEl.appendChild(accSec);

    function renderGroup(title, items) {
      if (!items || !items.length) { return; }
      var sec = make("section", "ov-section");
      sec.appendChild(make("h3", "", title + " (" + items.length + ")"));
      var grid = make("div", "cards-grid");
      items.slice(0, 18).forEach(function (item) {
        var card = make("div", "entity-card");
        card.addEventListener("click", function () { inspectEntityById(item.entity_id); });
        var top = make("div", "row");
        top.appendChild(make("span", "badge", String(item.type || title).toUpperCase()));
        card.appendChild(top);
        card.appendChild(make("div", "mono", item.full_name || item.display_value || item.value || item.canonical_value || ""));
        if (item.language) {
          card.appendChild(make("span", "muted", "lang: " + item.language));
        }
        var safeUrl = item.url ? isSafeHref(item.url) : null;
        if (safeUrl) {
          var a = document.createElement("a");
          a.setAttribute("href", safeUrl);
          a.setAttribute("target", "_blank");
          a.setAttribute("rel", "noopener noreferrer");
          a.textContent = safeUrl;
          a.addEventListener("click", function (ev) { ev.stopPropagation(); });
          card.appendChild(a);
        }
        grid.appendChild(card);
      });
      sec.appendChild(grid);
      contentEl.appendChild(sec);
    }

    renderGroup("Emails", ov.emails);
    renderGroup("Phones", ov.phones);
    renderGroup("Domains & Subdomains", ov.domains);
    renderGroup("Repositories", ov.repos);
    renderGroup("IPs & ASNs", ov.ips);
  }

  function renderAttackPaths() {
    var apSec = byId("attack-paths-section");
    if (!apSec) { return; }
    apSec.textContent = "";
    var findings = state.findings || [];
    apSec.appendChild(make("h3", "", "Correlated Attack Paths (" + findings.length + ")"));
    if (!findings.length) {
      apSec.appendChild(make("p", "muted", "No attack-path correlation rules triggered yet."));
      return;
    }
    var grid = make("div", "cards-grid");
    findings.forEach(function (item) {
      var sev = String(item.severity || "info").toLowerCase();
      var card = make("div", "attack-path-card sev-" + sev);
      var head = make("div", "row");
      var sevBadge = (sev === "critical" || sev === "high") ? "CONTRADICTED" : (sev === "medium" ? "SINGLE_SOURCE_LEAD" : "AI_INFERRED");
      head.appendChild(make("span", "badge " + sevBadge, sev.toUpperCase()));
      head.appendChild(make("span", "badge " + String(item.epistemic_status || ""), String(item.epistemic_status || "")));
      head.appendChild(make("span", "spacer"));
      head.appendChild(make("span", "mono muted", "risk " + Number(item.risk_score || 0).toFixed(1)));
      card.appendChild(head);
      card.appendChild(make("strong", "", String(item.title || item.rule_id || "Finding")));
      if (item.evidence_summary) {
        card.appendChild(make("div", "muted", String(item.evidence_summary)));
      }
      var steps = item.attack_path || [];
      if (steps.length) {
        var ol = make("ol", "attack-path-steps");
        steps.forEach(function (stepText) {
          ol.appendChild(make("li", "", String(stepText)));
        });
        card.appendChild(ol);
      }
      if (item.cited_artifact_ids && item.cited_artifact_ids.length) {
        card.appendChild(make("div", "mono muted", "artifacts: " + item.cited_artifact_ids.join(", ")));
      }
      card.addEventListener("click", function () {
        var eids = item.matched_entity_ids || [];
        if (eids.length) { inspectEntityById(eids[0]); }
      });
      grid.appendChild(card);
    });
    apSec.appendChild(grid);
  }

  function fetchVisuals() {
    return fetchCasePart("visuals", function (data) {
      state.visuals = data;
      renderVisuals(data);
    }).catch(function () { /* non-blocking visuals */ });
  }

  function renderVisuals(vis) {
    var grid = byId("visuals-grid");
    var clusBox = byId("visuals-clusters");
    if (!grid) { return; }
    grid.textContent = "";
    if (clusBox) { clusBox.textContent = ""; }
    var items = (vis && vis.items) || [];
    var clusters = (vis && vis.clusters) || [];
    if (clusBox && clusters.length) {
      var banner = make("div", "ai-brief-card");
      var head = make("div", "row");
      head.appendChild(make("span", "sim-pill", clusters.length + " Perceptual Match Cluster(s)"));
      head.appendChild(make("strong", "", "Cross-Platform Visual Correlation"));
      banner.appendChild(head);
      clusters.forEach(function (cl) {
        var names = cl.labels || cl.filenames || cl.items || [];
        var simVal = cl.max_similarity_pct !== undefined ? cl.max_similarity_pct : (cl.similarity_pct || 100);
        var row = make("div", "mono muted",
          names.join(" ↔ ") + " — " + String(cl.hash_kind || "pHash") + " " +
          String(simVal) + "%");
        row.style.marginTop = "4px";
        row.style.fontSize = "12px";
        banner.appendChild(row);
      });
      clusBox.appendChild(banner);
    }
    if (!items.length) {
      grid.appendChild(make("p", "muted", "No harvested or uploaded images for this case yet."));
      return;
    }
    items.forEach(function (item) {
      var card = make("div", "visual-card");
      card.addEventListener("click", function () {
        if (item.entity_id) { inspectEntityById(item.entity_id); }
        else {
          renderInspector("media: " + (item.filename || "image"), "SINGLE_SOURCE_LEAD", {
            raw_output_sha256: item.sha256 || "—",
            source_tool: item.source_label || item.platform || "visual_harvester",
            confidence: 0.65,
            raw_evidence_snippet: JSON.stringify(item, null, 2)
          }, [], null, state.payload);
        }
      });
      var thumb = make("div", "visual-thumb");
      if (item.media_url) {
        var img = document.createElement("img");
        setAuthImageSrc(img, item.media_url);
        img.setAttribute("alt", String(item.filename || item.source_label || "visual asset"));
        thumb.appendChild(img);
      }
      card.appendChild(thumb);
      var body = make("div", "visual-body");
      var top = make("div", "row");
      top.appendChild(make("span", "badge", String(item.source_label || item.platform || "image").toUpperCase()));
      if (item.width && item.height) {
        top.appendChild(make("span", "exif-pill mono", item.width + "×" + item.height));
      }
      body.appendChild(top);
      body.appendChild(make("strong", "mono", item.filename || ""));
      if (item.sha256) {
        body.appendChild(make("div", "muted mono", "sha256: " + String(item.sha256).slice(0, 16) + "…"));
      }
      var exif = item.exif || {};
      var exifKeys = Object.keys(exif);
      if (exifKeys.length || item.gps) {
        var exRow = make("div", "row");
        if (item.gps) {
          exRow.appendChild(make("span", "badge CONTRADICTED", "GPS PRESENT"));
        }
        exifKeys.slice(0, 3).forEach(function (k) {
          exRow.appendChild(make("span", "exif-pill", k + ": " + String(exif[k]).slice(0, 28)));
        });
        body.appendChild(exRow);
      }
      var simMatches = item.similarity_matches || item.matches || [];
      simMatches.slice(0, 2).forEach(function (m) {
        body.appendChild(make("span", "sim-pill",
          "Matches " + String(m.other_label || m.other_filename || m.platform || m.filename) +
          " — " + String(m.hash_kind || "pHash") + " " +
          String(m.similarity_pct || 100) + "%"));
      });
      var linksObj = item.analyst_links || {};
      var linkKeys = Object.keys(linksObj);
      if (linkKeys.length || item.filename) {
        var actRow = make("div", "row");
        actRow.style.marginTop = "6px";
        if (item.filename) {
          var revBtn = make("button", "secondary compact", "Reverse Search (BYOK)");
          revBtn.type = "button";
          revBtn.addEventListener("click", function (ev) {
            ev.stopPropagation();
            openReverseImageModal(item.filename);
          });
          actRow.appendChild(revBtn);
        }
        linkKeys.forEach(function (k) {
          var safe = isSafeHref(linksObj[k]);
          if (safe) {
            var a = make("a", "dl-link", k);
            a.setAttribute("href", safe);
            a.setAttribute("target", "_blank");
            a.setAttribute("rel", "noopener noreferrer");
            a.addEventListener("click", function (ev) { ev.stopPropagation(); });
            actRow.appendChild(a);
          }
        });
        body.appendChild(actRow);
      }
      card.appendChild(body);
      grid.appendChild(card);
    });
  }

  var pendingReverseFilename = "";

  function openReverseImageModal(filename) {
    pendingReverseFilename = String(filename || "");
    var modal = byId("reverse-image-modal");
    if (!modal || !pendingReverseFilename) { return; }
    setText("rev-modal-filename", "File: " + pendingReverseFilename);
    setText("rev-modal-status", "");
    var cb = byId("rev-consent-checkbox");
    if (cb) { cb.checked = false; }
    modal.hidden = false;
  }

  function closeReverseImageModal() {
    var modal = byId("reverse-image-modal");
    if (modal) { modal.hidden = true; }
  }

  function submitReverseImageSearch() {
    if (!state.targetId || !pendingReverseFilename) { return; }
    var cb = byId("rev-consent-checkbox");
    if (!cb || !cb.checked) {
      setText("rev-modal-status", "Explicit per-image consent checkbox must be checked.");
      return;
    }
    var prov = byId("rev-provider-select") ? byId("rev-provider-select").value : "";
    setText("rev-modal-status", "Stripping metadata and querying provider…");
    api("/api/investigations/" + encodeURIComponent(state.targetId) + "/visuals/reverse-search", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        media_filename: pendingReverseFilename,
        provider: prov || null,
        allow_external_upload: true
      })
    }).then(function (data) {
      setText("rev-modal-status", "Recorded " + ((data && data.matches && data.matches.length) || 0) + " visual lead(s).");
      return refreshState();
    }).catch(function (err) {
      setText("rev-modal-status", String(err.message || err));
    });
  }

  function uploadVisualFile(event) {
    if (event) { event.preventDefault(); }
    if (!state.targetId) {
      setText("visual-upload-status", "Select or load an investigation first.");
      return;
    }
    var fileInput = byId("visual-upload-file");
    if (!fileInput || !fileInput.files || !fileInput.files[0]) {
      setText("visual-upload-status", "Choose a PNG, JPG, WEBP, or GIF image first.");
      return;
    }
    var file = fileInput.files[0];
    if (file.size > 5 * 1024 * 1024) {
      setText("visual-upload-status", "File exceeds 5 MB limit.");
      return;
    }
    var labelEl = byId("visual-upload-label");
    var labelVal = labelEl ? labelEl.value.trim() : "";
    var fd = new FormData();
    fd.append("file", file);
    if (labelVal) { fd.append("source_label", labelVal); }
    setText("visual-upload-status", "Uploading & extracting forensics…");
    var usedTok = getAuthToken();
    fetch("/api/investigations/" + encodeURIComponent(state.targetId) + "/visuals/upload", {
      method: "POST",
      headers: authHeaders(),
      body: fd
    }).then(function (resp) {
      if (resp.status === 401) {
        handleAuthRequired("API authentication required (401 Unauthorized).", usedTok);
        throw new Error("Bearer token required (HTTP 401)");
      }
      return resp.text().then(function (txt) {
        var data = {};
        try { data = txt ? JSON.parse(txt) : {}; } catch (err) { data = {}; }
        if (!resp.ok) {
          throw new Error(data.detail || data.errors || ("HTTP " + resp.status));
        }
        return data;
      });
    }).then(function () {
      fileInput.value = "";
      if (labelEl) { labelEl.value = ""; }
      setText("visual-upload-status", "Uploaded and analyzed.");
      fetchVisuals();
      fetchOverview();
    }).catch(function (err) {
      setText("visual-upload-status", "Error: " + String(err.message || err));
    });
  }

  var INNER_RING_TYPES = {
    username: true, email: true, phone: true, organization: true, location: true
  };

  function applyGraphTransform() {
    var viewport = byId("graph-viewport");
    if (!viewport) { return; }
    var view = state.graphView;
    viewport.setAttribute("transform", "translate(" + view.x + "," + view.y +
      ") scale(" + view.scale + ")");
  }

  function renderTypeFilters(allNodes) {
    var container = byId("type-filters");
    if (!container) { return; }
    var counts = {};
    allNodes.forEach(function (node) {
      counts[node.type] = (counts[node.type] || 0) + 1;
    });
    container.textContent = "";
    Object.keys(counts).sort().forEach(function (type) {
      var active = !state.graphView.hidden[type];
      var pill = make("button", "filter-pill" + (active ? " active" : ""),
        String(type) + " ");
      pill.type = "button";
      pill.setAttribute("aria-pressed", active ? "true" : "false");
      var count = make("span", "count", String(counts[type]));
      pill.appendChild(count);
      pill.addEventListener("click", function () {
        if (state.graphView.hidden[type]) {
          delete state.graphView.hidden[type];
        } else {
          state.graphView.hidden[type] = true;
        }
        if (state.payload) { renderGraph(state.payload); }
      });
      container.appendChild(pill);
    });
  }

  function clusterNodeLookup() {
    var map = {};
    var clusters = (state.analytics && (state.analytics.clusters || state.analytics.communities)) || [];
    clusters.forEach(function (cluster, idx) {
      var cid = Array.isArray(cluster) ? ("c" + (idx + 1)) : String(cluster.cluster_id || ("c" + (idx + 1)));
      var members = Array.isArray(cluster) ? cluster : (cluster.node_ids || []);
      members.forEach(function (nid) {
        map[nid] = cid;
      });
    });
    return map;
  }

  function updateClusterSelect() {
    var sel = byId("cluster-filter");
    if (!sel) { return; }
    var prev = state.graphView.cluster || "";
    sel.textContent = "";
    var allOpt = make("option", "", "All clusters");
    allOpt.value = "";
    sel.appendChild(allOpt);
    var clusters = (state.analytics && (state.analytics.clusters || state.analytics.communities)) || [];
    clusters.forEach(function (cluster, idx) {
      var members = Array.isArray(cluster) ? cluster : (cluster.node_ids || []);
      var cid = Array.isArray(cluster) ? ("c" + (idx + 1)) : String(cluster.cluster_id || ("c" + (idx + 1)));
      var size = Array.isArray(cluster) ? members.length : (cluster.size || members.length);
      var opt = make("option", "", cid + " (" + size + ")");
      opt.value = cid;
      if (cid === prev) { opt.selected = true; }
      sel.appendChild(opt);
    });
  }

  function pickPrimaryNode(nodes, payload) {
    if (!nodes || !nodes.length) { return null; }
    var seeds = (payload && payload.investigation && payload.investigation.seed_entity_ids) || [];
    var i;
    for (i = 0; i < nodes.length; i += 1) {
      if (nodes[i].type === "person") { return nodes[i]; }
    }
    if (seeds.length) {
      for (i = 0; i < nodes.length; i += 1) {
        if (seeds.indexOf(nodes[i].id) !== -1) { return nodes[i]; }
      }
    }
    return nodes[0];
  }

  function layoutGraph(nodes, edges) {
    var width = 960, height = 620, cx = width / 2, cy = height / 2;
    var positions = {}, targets = {};
    if (!nodes.length) { return positions; }
    var center = null;
    nodes.forEach(function (node) {
      if (!center && node.type === "person") { center = node; }
    });
    if (!center) { center = nodes[0]; }
    var centerId = center.id;
    var inner = [], outer = [];
    nodes.forEach(function (node) {
      if (node.id === centerId) { return; }
      if (INNER_RING_TYPES[node.type]) { inner.push(node); }
      else { outer.push(node); }
    });
    positions[centerId] = { x: cx, y: cy };
    targets[centerId] = { x: cx, y: cy, radius: 0, angle: 0 };
    function ring(list, baseRadius, phase) {
      var count = list.length;
      list.forEach(function (node, index) {
        var angle = phase + (2 * Math.PI * index) / Math.max(1, count);
        var layer = Math.floor(index / 18);
        var radius = baseRadius + layer * 44;
        var x = cx + radius * Math.cos(angle);
        var y = cy + radius * Math.sin(angle);
        positions[node.id] = { x: x, y: y };
        targets[node.id] = { x: x, y: y, radius: radius, angle: angle };
      });
    }
    ring(inner, 185, -Math.PI / 2);
    ring(outer, 330, -Math.PI / 2 + 0.30);
    var ids = nodes.map(function (node) { return node.id; })
      .filter(function (id) { return !!positions[id]; });
    var edgePairs = edges.filter(function (edge) {
      return positions[edge.subject] && positions[edge.object];
    });

    var k_radial = 0.085, k_edge = 0.018, max_step = 8;
    for (var iteration = 0; iteration < 90; iteration += 1) {
      var displacement = {};
      ids.forEach(function (id) { displacement[id] = { x: 0, y: 0 }; });
      for (var i = 0; i < ids.length; i += 1) {
        for (var j = i + 1; j < ids.length; j += 1) {
          var a = positions[ids[i]], b = positions[ids[j]];
          var dx = a.x - b.x, dy = a.y - b.y;
          var dist2 = dx * dx + dy * dy;
          if (dist2 < 1) { dist2 = 1; }
          var dist = Math.sqrt(dist2);
          var repel = Math.min(32, 12000 / dist2);
          var ux = dx / dist, uy = dy / dist;
          displacement[ids[i]].x += ux * repel;
          displacement[ids[i]].y += uy * repel;
          displacement[ids[j]].x -= ux * repel;
          displacement[ids[j]].y -= uy * repel;
        }
      }
      edgePairs.forEach(function (edge) {
        var a = positions[edge.subject], b = positions[edge.object];
        var dx = b.x - a.x, dy = b.y - a.y;
        var dist = Math.sqrt(dx * dx + dy * dy) || 1;
        var spring = (dist - 155) * k_edge;
        var ux = dx / dist, uy = dy / dist;
        displacement[edge.subject].x += ux * spring;
        displacement[edge.subject].y += uy * spring;
        displacement[edge.object].x -= ux * spring;
        displacement[edge.object].y -= uy * spring;
      });
      ids.forEach(function (id) {
        if (id === centerId) { return; }
        var target = targets[id];
        displacement[id].x += (target.x - positions[id].x) * k_radial;
        displacement[id].y += (target.y - positions[id].y) * k_radial;
        positions[id].x += Math.max(-max_step, Math.min(max_step, displacement[id].x));
        positions[id].y += Math.max(-max_step, Math.min(max_step, displacement[id].y));
      });
    }

    var maxRadius = 1;
    ids.forEach(function (id) {
      if (id === centerId) { return; }
      var dx = positions[id].x - cx, dy = positions[id].y - cy;
      maxRadius = Math.max(maxRadius, Math.sqrt(dx * dx + dy * dy));
    });
    // Circular aspect-preserving fit inside viewport radius.
    var fitRadius = Math.min(width, height) / 2 - 42;
    var fitScale = Math.min(1, fitRadius / maxRadius);
    ids.forEach(function (id) {
      if (id === centerId) {
        positions[id].x = cx;
        positions[id].y = cy;
        return;
      }
      positions[id].x = cx + (positions[id].x - cx) * fitScale;
      positions[id].y = cy + (positions[id].y - cy) * fitScale;
    });
    return positions;
  }

  function renderGraph(payload) {
    var svg = byId("graph");
    if (!svg) { return; }
    while (svg.firstChild) { svg.removeChild(svg.firstChild); }
    var graph = payload.graph || { nodes: [], edges: [] };
    var nodes = graph.nodes || [];
    var edges = graph.edges || [];
    var firstRun = byId("first-run-panel");
    if (firstRun) { firstRun.hidden = nodes.length > 0; }
    renderTypeFilters(nodes);
    if (!nodes.length) {
      var empty = svgNode("text", "empty");
      empty.setAttribute("x", "28");
      empty.setAttribute("y", "44");
      empty.textContent = "No graph data yet — start an investigation.";
      svg.appendChild(empty);
      renderCytoscape([], [], {}, payload);
      return;
    }
    var hypothesisCount = nodes.filter(function (node) {
      return !!node.is_hypothesis;
    }).length;
    setText("hyp-count", String(hypothesisCount));
    var clusters = clusterNodeLookup();
    var clusterFilter = state.graphView.cluster || "";
    var visibleNodes = nodes.filter(function (node) {
      if (state.graphView.hidden[node.type]) { return false; }
      if (node.is_hypothesis && !state.graphView.showHypotheses) { return false; }
      if (clusterFilter && clusters[node.id] !== clusterFilter) { return false; }
      return true;
    });
    var visibleIds = {};
    visibleNodes.forEach(function (node) { visibleIds[node.id] = true; });
    var visibleEdges = edges.filter(function (edge) {
      return visibleIds[edge.subject] && visibleIds[edge.object];
    });
    var positions = layoutGraph(visibleNodes, visibleEdges);
    var viewport = svgNode("g");
    viewport.setAttribute("id", "graph-viewport");
    var search = String(state.graphView.search || "").toLowerCase();
    var nodeRadius = visibleNodes.length > 90 ? 11 : 15;
    var showEdgeLabels = !!state.graphView.showEdgeLabels;
    var pathEdges = state.graphView.shortestPathEdges || {};
    var pathNodes = state.graphView.shortestPathNodes || {};
    visibleEdges.forEach(function (edge) {
      var from = positions[edge.subject], to = positions[edge.object];
      if (!from || !to) { return; }
      var isPath = !!pathEdges[edge.id];
      var line = svgNode("line", "edge-line" + (isPath ? " path-highlight" : ""));
      line.setAttribute("x1", from.x); line.setAttribute("y1", from.y);
      line.setAttribute("x2", to.x); line.setAttribute("y2", to.y);
      line.addEventListener("click", function () { inspectClaim(edge, payload); });
      var tip = svgNode("title");
      tip.textContent = edge.predicate + " (" +
        Number(edge.confidence || 0).toFixed(2) + ")";
      line.appendChild(tip);
      viewport.appendChild(line);
      if (showEdgeLabels) {
        var label = svgNode("text", "edge-label");
        label.setAttribute("x", (from.x + to.x) / 2);
        label.setAttribute("y", (from.y + to.y) / 2 - 3);
        label.setAttribute("text-anchor", "middle");
        label.textContent = edge.predicate + " " +
          Number(edge.confidence || 0).toFixed(2);
        viewport.appendChild(label);
      }
    });
    visibleNodes.forEach(function (node) {
      var position = positions[node.id];
      if (!position) { return; }
      var group = svgNode("g", "node");
      if (search) {
        var haystack = (String(node.type) + " " + String(node.value)).toLowerCase();
        group.setAttribute("class", "node " +
          (haystack.indexOf(search) !== -1 ? "node-match" : "node-dim"));
      } else if (Object.keys(pathNodes).length) {
        group.setAttribute("class", "node " +
          (pathNodes[node.id] ? "node-match" : "node-dim"));
      }
      group.setAttribute("transform", "translate(" + position.x + "," + position.y + ")");
      var circle = svgNode("circle", "node-circle");
      circle.setAttribute("r", String(nodeRadius));
      circle.setAttribute("fill", TYPE_COLORS[node.type] || "#64748b");
      circle.addEventListener("click", function () { inspectEntity(node, payload); });
      var tip = svgNode("title");
      tip.textContent = node.type + ": " + node.value;
      circle.appendChild(tip);
      group.appendChild(circle);
      if (visibleNodes.length <= 150) {
        var typeLabel = svgNode("text", "node-label");
        typeLabel.setAttribute("text-anchor", "middle");
        typeLabel.setAttribute("y", String(nodeRadius + 14));
        typeLabel.textContent = String(node.type) + " · " +
          String(node.status || "").slice(0, 10);
        group.appendChild(typeLabel);
        var valueLabel = svgNode("text", "node-label");
        valueLabel.setAttribute("text-anchor", "middle");
        valueLabel.setAttribute("y", String(nodeRadius + 27));
        valueLabel.textContent = String(node.value || "").slice(0, 22);
        group.appendChild(valueLabel);
      }
      viewport.appendChild(group);
    });
    svg.appendChild(viewport);
    applyGraphTransform();
    renderCytoscape(visibleNodes, visibleEdges, positions, payload);

    // Auto-select primary subject node so Inspector is immediately informative
    var stillPresent = state.selectedNode && visibleIds[state.selectedNode.id];
    if (!stillPresent && visibleNodes.length && !byId("tab-review").classList.contains("active")) {
      var primary = pickPrimaryNode(visibleNodes, payload);
      if (primary) { inspectEntity(primary, payload); }
    }
    clearError();
  }

  function themeToken(name, fallback) {
    try {
      var cs = window.getComputedStyle(document.documentElement);
      var val = cs.getPropertyValue(name);
      return (val && val.trim()) ? val.trim() : fallback;
    } catch (err) {
      return fallback;
    }
  }

  function cytoscapeStyles() {
    var cyBg = themeToken("--bg", "#f4f6f6");
    var cyText = themeToken("--text", "#172729");
    var cyMuted = themeToken("--muted", "#526467");
    var cyEdge = themeToken("--cy-edge", cyMuted);
    var cyLabelBg = themeToken("--cy-label-bg", "#ffffff");
    var cyAccent = themeToken("--accent", "#00675d");
    var cyCrimson = themeToken("--crimson", "#9d342c");
    var cyOchre = themeToken("--ochre", "#854808");
    return [
      {
        selector: "node",
        style: {
          "background-color": "data(color)",
          "shape": "data(shape)",
          "width": "data(size)",
          "height": "data(size)",
          "label": "data(label)",
          "color": cyText,
          "font-size": "11px",
          "font-weight": "600",
          "font-family": "Segoe UI, system-ui, sans-serif",
          "text-valign": "bottom",
          "text-margin-y": 6,
          "text-background-color": cyLabelBg,
          "text-background-opacity": 0.92,
          "text-background-padding": "3px",
          "text-background-shape": "roundrectangle",
          "border-width": 2,
          "border-color": cyBg
        }
      },
      {
        selector: "edge",
        style: {
          "width": "data(width)",
          "line-color": cyEdge,
          "target-arrow-color": cyEdge,
          "target-arrow-shape": "triangle",
          "curve-style": "bezier",
          "label": "data(label)",
          "font-size": "9.5px",
          "color": cyMuted,
          "text-background-color": cyLabelBg,
          "text-background-opacity": 0.92,
          "text-background-padding": "3px",
          "text-background-shape": "roundrectangle"
        }
      },
      { selector: "node.hyp", style: { "border-style": "dashed", "border-color": cyOchre } },
      { selector: "node.matched", style: { "border-width": 4, "border-color": cyAccent } },
      { selector: "node.path-node", style: { "border-width": 4, "border-color": cyAccent } },
      { selector: "edge.path-edge", style: { "line-color": cyAccent, "target-arrow-color": cyAccent, "width": 3.5 } },
      { selector: "edge.contradicted", style: { "line-color": cyCrimson, "target-arrow-color": cyCrimson, "line-style": "dashed" } },
      { selector: ".dimmed", style: { "opacity": 0.2 } }
    ];
  }

  function syncGraphRendererVisibility() {
    var cyEl = byId("cy-graph");
    var svgEl = byId("graph");
    var toggleBtn = byId("toggle-graph-engine");
    if (!cyEl || !svgEl) { return; }
    var canCy = typeof window.cytoscape === "function";
    var useCy = (state.graphView.renderer === "cy" && canCy) ||
      (state.graphView.renderer === "auto" && canCy);
    cyEl.classList.toggle("graph-hidden", !useCy);
    svgEl.classList.toggle("graph-hidden", useCy);
    if (toggleBtn) {
      toggleBtn.textContent = useCy ? "View: Cytoscape" : "View: SVG";
    }
  }

  function renderCytoscape(visibleNodes, visibleEdges, positions, payload) {
    syncGraphRendererVisibility();
    var cyEl = byId("cy-graph");
    if (!cyEl || typeof window.cytoscape !== "function") { return; }
    var degreeMap = (state.analytics && (state.analytics.degree_centrality ||
      (state.analytics.centrality && state.analytics.centrality.degree))) || {};
    var search = String(state.graphView.search || "").toLowerCase();
    var pathNodes = state.graphView.shortestPathNodes || {};
    var pathEdges = state.graphView.shortestPathEdges || {};
    var hasPath = Object.keys(pathNodes).length > 0;
    var elements = [];
    var nodeMap = {};
    var edgeMap = {};
    visibleNodes.forEach(function (node) {
      nodeMap[node.id] = node;
      var deg = Number(degreeMap[node.id] || 0);
      var size = Math.round(30 + Math.min(28, deg * 44));
      var matchesSearch = search ?
        (String(node.type) + " " + String(node.value)).toLowerCase().indexOf(search) !== -1 : false;
      var classes = [];
      if (search) { classes.push(matchesSearch ? "matched" : "dimmed"); }
      else if (hasPath) { classes.push(pathNodes[node.id] ? "path-node" : "dimmed"); }
      if (node.is_hypothesis) { classes.push("hyp"); }
      elements.push({
        data: {
          id: node.id,
          label: String(node.value || "").slice(0, 24),
          type: node.type,
          status: node.status,
          color: TYPE_COLORS[node.type] || "#64748b",
          shape: TYPE_SHAPES[node.type] || "ellipse",
          size: size
        },
        position: positions[node.id] || { x: 480, y: 310 },
        classes: classes.join(" ")
      });
    });
    visibleEdges.forEach(function (edge) {
      edgeMap[edge.id] = edge;
      var conf = Number(edge.confidence || 0.3);
      var classes = [];
      if (pathEdges[edge.id]) { classes.push("path-edge"); }
      else if (hasPath) { classes.push("dimmed"); }
      if (edge.status === "CONTRADICTED") { classes.push("contradicted"); }
      elements.push({
        data: {
          id: edge.id,
          source: edge.subject,
          target: edge.object,
          label: state.graphView.showEdgeLabels ?
            (edge.predicate + " " + conf.toFixed(2)) : "",
          width: Math.max(1.2, Math.min(4.5, 1 + conf * 3.2))
        },
        classes: classes.join(" ")
      });
    });
    if (state.cy) {
      try { state.cy.destroy(); } catch (err) { /* ignore */ }
      state.cy = null;
    }
    var useCose = visibleNodes.length > 1 && visibleNodes.length <= 160;
    state.cy = window.cytoscape({
      container: cyEl,
      elements: elements,
      style: cytoscapeStyles(),
      layout: useCose ? {
        name: "cose",
        animate: false,
        fit: true,
        padding: 52,
        nodeRepulsion: 24000,
        nodeOverlap: 36,
        idealEdgeLength: 160,
        gravity: 0.25,
        numIter: 600
      } : { name: "preset" },
      minZoom: 0.25,
      maxZoom: 3.5,
      wheelSensitivity: 0.25
    });
    state.cy.on("tap", "node", function (evt) {
      var node = nodeMap[evt.target.id()];
      if (node && state.payload) { inspectEntity(node, state.payload); }
    });
    state.cy.on("tap", "edge", function (evt) {
      var edge = edgeMap[evt.target.id()];
      if (edge && state.payload) { inspectClaim(edge, state.payload); }
    });
    state.cy.fit(undefined, 40);
  }

  function zoomGraph(factor) {
    var view = state.graphView;
    view.scale = Math.max(0.3, Math.min(3.5, view.scale * factor));
    applyGraphTransform();
    if (state.cy) {
      state.cy.zoom(state.cy.zoom() * factor);
      state.cy.center();
    }
  }

  function resetGraphView() {
    state.graphView.x = 0;
    state.graphView.y = 0;
    state.graphView.scale = 1;
    applyGraphTransform();
    if (state.cy) { state.cy.fit(undefined, 40); }
  }

  function configureGraphInteraction() {
    var svg = byId("graph");
    if (!svg || svg.dataset.interactive === "1") { return; }
    svg.dataset.interactive = "1";
    svg.addEventListener("wheel", function (event) {
      event.preventDefault();
      zoomGraph(event.deltaY < 0 ? 1.12 : 0.89);
    }, { passive: false });
    var drag = null;
    svg.addEventListener("mousedown", function (event) {
      if (event.target && event.target.closest &&
          event.target.closest(".node")) { return; }
      drag = { x: event.clientX, y: event.clientY,
               startX: state.graphView.x, startY: state.graphView.y };
    });
    window.addEventListener("mousemove", function (event) {
      if (!drag) { return; }
      state.graphView.x = drag.startX + (event.clientX - drag.x);
      state.graphView.y = drag.startY + (event.clientY - drag.y);
      applyGraphTransform();
    });
    window.addEventListener("mouseup", function () { drag = null; });
  }

  function clearForm() {
    ["in-raw", "in-name", "in-usernames", "in-emails", "in-domains",
     "in-phones", "in-org", "in-location", "in-urls", "in-ips",
     "in-allow-domains", "in-default-region", "in-seed-images"].forEach(function (id) {
      var node = byId(id);
      if (node) { node.value = ""; }
    });
    if (byId("in-profile")) { byId("in-profile").value = "standard"; }
    ["in-active", "in-wait"].forEach(function (id) {
      var node = byId(id);
      if (node) { node.checked = false; }
    });
    var defaults = { "in-max-iterations": "16", "in-max-tool-calls": "20",
                     "in-timeout": "600", "in-threshold": "0.12" };
    Object.keys(defaults).forEach(function (id) {
      var node = byId(id);
      if (node) { node.value = defaults[id]; }
    });
    ["show-hypotheses", "show-edge-labels"].forEach(function (id) {
      var node = byId(id);
      if (node) { node.checked = false; }
    });
    state.graphView.showHypotheses = false;
    state.graphView.showEdgeLabels = false;
    if (state.payload) { renderGraph(state.payload); }
    clearError();
  }

  function firstArtifact(claims, payload) {
    var artifacts = (payload && payload.artifacts) || {};
    for (var index = 0; index < claims.length; index += 1) {
      var ids = claims[index].artifact_ids || [];
      for (var inner = 0; inner < ids.length; inner += 1) {
        if (artifacts[ids[inner]]) { return artifacts[ids[inner]]; }
      }
    }
    return null;
  }

  function renderInspectorExtras(entityId, artifact, payload) {
    var qBox = byId("inspector-quarantine");
    if (qBox) {
      qBox.textContent = "";
      var snippet = artifact ? String(artifact.raw_evidence_snippet || "") : "";
      if (snippet.indexOf("INJECTION") !== -1 || snippet.indexOf("</untrusted") !== -1) {
        qBox.appendChild(make("div", "quarantine-alert",
          "Quarantine notice: untrusted OSINT snippet sanitized."));
      }
    }
    var cBox = byId("inspector-contradictions");
    if (cBox) {
      cBox.textContent = "";
      var contradictions = (payload && payload.contradictions) || [];
      var matched = entityId ? contradictions.filter(function (c) {
        return c.subject_id === entityId;
      }) : [];
      if (matched.length) {
        cBox.appendChild(make("div", "muted", "Contradictions (" + matched.length + ")"));
        matched.forEach(function (c) {
          var row = make("div", "claim-line");
          row.appendChild(make("span", c.resolved ? "badge" : "badge CONTRADICTED", c.resolved ? "Resolved" : "Open"));
          row.appendChild(make("span", "", " " + String(c.predicate || "")));
          cBox.appendChild(row);
        });
      }
    }
  }

  function renderInspector(title, badge, artifact, claims, entityId, payload) {
    setText("inspector-title", title);
    var badgeNode = byId("epistemic-badge");
    if (badgeNode) {
      badgeNode.className = "badge " + String(badge || "");
      badgeNode.textContent = badge || "—";
    }
    setText("artifact-sha", artifact ? artifact.raw_output_sha256 : "no cited artifact");
    setText("artifact-tool", artifact ? artifact.source_tool : "—");
    setText("artifact-confidence", artifact ? Number(artifact.confidence || 0).toFixed(3) : "—");
    setText("artifact-snippet", artifact ? artifact.raw_evidence_snippet : "No evidence artifact attached.");
    renderInspectorExtras(entityId, artifact, payload);
    var container = byId("inspector-claims");
    if (!container) { return; }
    while (container.firstChild) { container.removeChild(container.firstChild); }
    (claims || []).slice(0, 12).forEach(function (claim) {
      var line = make("div", "claim-line");
      line.appendChild(make("span", "", String(claim.predicate || "")));
      line.appendChild(make("span", "muted", " → " + String(claim.object || "")));
      var status = make("span", "badge " + String(claim.status || ""), claim.status || "");
      status.style.marginLeft = "6px";
      line.appendChild(status);
      line.appendChild(make("span", "muted",
        " " + Number(claim.confidence || 0).toFixed(2)));
      var citationIds = claim.artifact_ids || [];
      if (citationIds.length) {
        line.appendChild(make("div", "mono muted", "Citations: " + citationIds.join(", ")));
      }
      container.appendChild(line);
    });
  }

  function inspectEntity(node, payload) {
    state.selectedNode = node;
    var pivotBtn = byId("inspect-pivot-btn");
    var srcBtn = byId("set-path-source-btn");
    var dstBtn = byId("find-path-btn");
    if (pivotBtn) { pivotBtn.disabled = false; }
    if (srcBtn) { srcBtn.disabled = false; }
    if (dstBtn) { dstBtn.disabled = !state.pathSourceId || state.pathSourceId === node.id; }
    var claims = node.claims || [];
    renderInspector(node.type + ": " + node.value, null,
      firstArtifact(claims, payload), claims, node.id, payload);
    markChecklistStep(2);
  }

  function inspectClaim(edge, payload) {
    state.selectedNode = null;
    var pivotBtn = byId("inspect-pivot-btn");
    if (pivotBtn) { pivotBtn.disabled = true; }
    var claim = {
      predicate: edge.predicate,
      object: edge.object,
      status: edge.status,
      confidence: edge.confidence,
      artifact_ids: edge.artifact_ids || []
    };
    renderInspector("edge: " + edge.predicate, edge.status,
      firstArtifact([claim], payload), [claim], null, payload);
  }

  function renderTelemetry(payload) {
    var container = byId("telemetry");
    if (!container) { return; }
    while (container.firstChild) { container.removeChild(container.firstChild); }
    var ledger = payload.ledger || [];
    var hypotheses = payload.hypotheses || [];
    var contradictions = payload.contradictions || [];
    var pivots = payload.pivots || [];

    function section(title, rows, emptyText) {
      var box = make("section", "telemetry-section");
      box.appendChild(make("h3", "", title));
      if (!rows.length) {
        box.appendChild(make("p", "muted", emptyText));
        return box;
      }
      var list = make("ul", "telemetry-list");
      rows.forEach(function (row) { list.appendChild(row); });
      box.appendChild(list);
      return box;
    }

    container.appendChild(section("Queued Next Pivots", pivots.slice(0, 15).map(function (pivot) {
      var item = make("li", "row");
      var label = make("span", "", pivot.tool_id + " · score ");
      label.appendChild(make("span", "pivot-score", Number(pivot.score || 0).toFixed(3)));
      item.appendChild(label);
      item.appendChild(make("span", "muted", " — " + String(pivot.rationale || "").slice(0, 80)));
      item.appendChild(make("span", "spacer"));
      var btn = make("button", "secondary compact", "Execute");
      btn.type = "button";
      btn.addEventListener("click", function () { runSpecificPivot(pivot.pivot_id); });
      item.appendChild(btn);
      return item;
    }), "No pending ranked pivots."));

    container.appendChild(section("Execution ledger", ledger.slice(-40).map(function (entry) {
      var item = make("li");
      item.appendChild(make("b", "", entry.tool_id));
      item.appendChild(make("span", "muted", " · " + entry.status +
        " · " + entry.duration_ms + "ms"));
      if (entry.error_code) { item.appendChild(make("span", "", " · " + entry.error_code)); }
      return item;
    }), "No tool executions yet."));

    container.appendChild(section("Open / recent hypotheses", hypotheses.slice(-40).map(function (hypothesis) {
      var item = make("li");
      item.appendChild(make("span", "badge", hypothesis.status));
      item.appendChild(make("span", "", " " + hypothesis.type + " — " + hypothesis.question));
      return item;
    }), "No hypotheses yet."));

    container.appendChild(section("Contradictions", contradictions.map(function (contradiction) {
      var item = make("li", "row");
      item.appendChild(make("span", "badge CONTRADICTED", "CONTRADICTED"));
      item.appendChild(make("span", "", " " + contradiction.predicate + " on " +
        contradiction.subject + (contradiction.resolved ? " (resolved)" : " (unresolved)")));
      if (!contradiction.resolved && state.targetId && contradiction.contradiction_id) {
        item.appendChild(make("span", "spacer"));
        var review = make("button", "secondary compact", "Review disagreement");
        review.type = "button";
        review.addEventListener("click", function () {
          activateTab("review", contradiction.contradiction_id);
        });
        item.append(review);
      }
      return item;
    }), "No functional contradictions detected."));

    var analyticsBox = make("section", "telemetry-section");
    analyticsBox.appendChild(make("h3", "", "Graph Analytics Summary"));
    analyticsBox.id = "analytics-summary-box";
    analyticsBox.appendChild(make("p", "muted", "Analytics load automatically for active investigations."));
    container.appendChild(analyticsBox);
    renderAnalyticsSummary();
  }

  function renderAnalyticsSummary() {
    var box = byId("analytics-summary-box");
    if (!box || !state.analytics) { return; }
    while (box.children.length > 1) { box.removeChild(box.lastChild); }
    var a = state.analytics;
    var clusters = a.clusters || a.communities || [];
    var bridges = a.bridge_entities || a.bridges || [];
    var phashes = a.perceptual_hash_clusters || a.phash_correlations || [];
    var summary = make("p", "mono", "clusters: " + clusters.length +
      " · bridges: " + bridges.length + " · phash/favicon groups: " + phashes.length);
    box.appendChild(summary);
    var deg = a.degree_centrality || (a.centrality && a.centrality.degree) || {};
    var top = Object.keys(deg).sort(function (x, y) { return deg[y] - deg[x]; }).slice(0, 6);
    if (top.length) {
      var list = make("ul", "telemetry-list");
      top.forEach(function (nid) {
        var li = make("li");
        li.textContent = nid + " · degree centrality " + Number(deg[nid] || 0).toFixed(3);
        list.appendChild(li);
      });
      box.appendChild(list);
    }
  }

  function fetchAnalytics() {
    return fetchCasePart("analytics", function (data) {
      state.analytics = data;
      updateClusterSelect();
      renderAnalyticsSummary();
      if (state.payload) { renderGraph(state.payload); }
    }).catch(function () { /* non-blocking advisory analytics */ });
  }

  function findShortestPath() {
    if (!state.targetId || !state.pathSourceId || !state.selectedNode) { return; }
    var destId = state.selectedNode.id;
    api("/api/investigations/" + encodeURIComponent(state.targetId) +
      "/analytics?source_id=" + encodeURIComponent(state.pathSourceId) +
      "&dest_id=" + encodeURIComponent(destId))
      .then(function (data) {
        var sp = data && data.shortest_path;
        state.graphView.shortestPathNodes = {};
        state.graphView.shortestPathEdges = {};
        if (sp && sp.found) {
          var pathIds = sp.path || sp.node_ids || [];
          pathIds.forEach(function (id) { state.graphView.shortestPathNodes[id] = true; });
          (sp.edges || []).forEach(function (e) { if (e.claim_id) { state.graphView.shortestPathEdges[e.claim_id] = true; } });
          var hops = (sp.length !== undefined && sp.length !== null) ? sp.length : (sp.hops || 0);
          setText("path-status-line", "Path found: " + hops + " hops");
        } else {
          setText("path-status-line", "No path between selected entities");
        }
        if (state.payload) { renderGraph(state.payload); }
      }).catch(function (err) { showError(err); });
  }

  function clearShortestPath() {
    state.pathSourceId = null;
    state.graphView.shortestPathNodes = {};
    state.graphView.shortestPathEdges = {};
    setText("path-status-line", "");
    var dstBtn = byId("find-path-btn");
    if (dstBtn) { dstBtn.disabled = true; }
    if (state.payload) { renderGraph(state.payload); }
  }

  function fetchTimeline() {
    return fetchCasePart("timeline", function (data) {
      var list = byId("timeline-list");
      if (!list) { return; }
      list.textContent = "";
      var events = (data && data.events) || [];
      setText("timeline-summary", events.length + " event(s)");
      if (!events.length) {
        list.appendChild(make("li", "muted", "No timeline events recorded yet."));
        return;
      }
      events.forEach(function (ev) {
        var li = make("li");
        li.appendChild(make("span", "timeline-ts muted", String(ev.timestamp_utc || "") + " "));
        li.appendChild(make("span", "badge", String(ev.event_type || ev.kind || "event")));
        li.appendChild(make("strong", "", " " + String(ev.title || "")));
        if (ev.detail) {
          li.appendChild(make("div", "muted", String(ev.detail).slice(0, 180)));
        }
        list.appendChild(li);
      });
    }).catch(function () { /* ignore transient timeline errors */ });
  }

  function runCaseDiff() {
    var otherId = byId("diff-target-select") ? byId("diff-target-select").value : "";
    if (!state.targetId || !otherId) {
      setText("diff-results", "Select an active investigation and a comparison case first.");
      return;
    }
    activateTab("timeline");
    api("/api/investigations/" + encodeURIComponent(state.targetId) +
      "/diff/" + encodeURIComponent(otherId)).then(function (data) {
      var box = byId("diff-results");
      if (!box) { return; }
      box.textContent = "";
      var summary = data.summary || {};
      box.appendChild(make("div", "mono",
        "Compared " + state.targetId + " vs " + otherId + " — added: " +
        (summary.added_count || (data.added_entities || []).length) +
        " · removed: " + (summary.removed_count || (data.removed_entities || []).length) +
        " · status changes: " + (data.status_changes || []).length));
      var ul = make("ul", "telemetry-list");
      (data.added_entities || []).slice(0, 25).forEach(function (ent) {
        ul.appendChild(make("li", "", "+ " + ent.type + ": " + (ent.canonical_value || ent.value || "")));
      });
      (data.removed_entities || []).slice(0, 25).forEach(function (ent) {
        ul.appendChild(make("li", "", "- " + ent.type + ": " + (ent.canonical_value || ent.value || "")));
      });
      box.appendChild(ul);
    }).catch(function (err) { showError(err); });
  }

  function renderAiInsights(payload) {
    var list = byId("ai-insights-list");
    if (!list) { return; }
    list.textContent = "";
    var items = (payload && payload.ai_insights) || [];
    if (!items.length) {
      list.appendChild(make("p", "muted", "No AI reflections recorded for this case yet."));
      return;
    }
    items.forEach(function (ins) {
      var card = make("div", "claim-line");
      var head = make("div", "row");
      head.appendChild(make("span", "badge AI_INFERRED", ins.epistemic_provenance || "AI_INFERRED"));
      head.appendChild(make("span", "mono muted",
        " " + (ins.provider || "") + "/" + (ins.model || "") + " · " + (ins.kind || "reflection")));
      card.appendChild(head);
      card.appendChild(make("div", "", ins.summary || ""));
      list.appendChild(card);
    });
  }

  function copyTextToClipboard(text, statusEl) {
    var val = String(text || "");
    if (!val) { return; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(val).then(function () {
        if (statusEl) { statusEl.textContent = "Copied!"; }
      }).catch(function () {
        if (statusEl) { statusEl.textContent = "Select and copy manually."; }
      });
      return;
    }
    var ta = document.createElement("textarea");
    ta.value = val;
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      if (statusEl) { statusEl.textContent = "Copied!"; }
    } catch (err) {
      if (statusEl) { statusEl.textContent = "Copy unavailable."; }
    }
    document.body.removeChild(ta);
  }

  function renderAiLabStatus(data) {
    var preset = String(data.preset || (data.enabled ? (data.provider === "ollama" ? "vram_8gb" : "cloud_byok") : "disabled"));
    var railPreset = byId("ai-preset");
    if (railPreset && preset) { railPreset.value = preset; }
    var labBadge = byId("ai-lab-badge");
    if (labBadge) { labBadge.textContent = data.enabled ? (preset + " · " + String(data.provider || "")) : "off"; }

    var statusEl = byId("ai-models-status");
    if (statusEl) {
      var installed = data.installed_models || [];
      var missing = data.missing_models || [];
      var parts = [];
      parts.push("Installed: " + (installed.length ? installed.join(", ") : "none detected"));
      if (missing.length) { parts.push("Missing: " + missing.join(", ")); }
      statusEl.textContent = parts.join(" | ");
    }
    var pullBox = byId("ai-pull-commands");
    if (pullBox) {
      pullBox.textContent = "";
      var cmds = data.pull_commands || [];
      if (!cmds.length && data.models && data.provider === "ollama") {
        if (data.models.ollama) { cmds.push("ollama pull " + data.models.ollama); }
        if (data.models.ollama_vision) { cmds.push("ollama pull " + data.models.ollama_vision); }
      }
      cmds.forEach(function (cmd) {
        var row = make("div", "pull-cmd-row");
        row.appendChild(make("code", "mono", String(cmd)));
        var btn = make("button", "secondary compact", "Copy");
        btn.type = "button";
        btn.addEventListener("click", function () {
          copyTextToClipboard(cmd, btn);
          window.setTimeout(function () { btn.textContent = "Copy"; }, 1400);
        });
        row.appendChild(btn);
        pullBox.appendChild(row);
      });
    }
  }

  function refreshAiStatus(probe) {
    return api("/api/ai/status" + (probe ? "?probe_local=true" : "")).then(function (data) {
      var enabled = !!data.enabled;
      var provider = String(data.provider || "disabled");
      var mode = String(data.mode || (!enabled || provider === "disabled" ? "off" :
        (provider === "local_embedded" ? "local_embedded" :
          ((provider === "ollama" || provider === "lmstudio") ? "ollama" : "cloud"))));
      var modeSel = byId("ai-mode-select");
      if (modeSel) { modeSel.value = mode; }
      var badge = byId("ai-status-badge");
      if (badge) { badge.textContent = enabled ? mode : "off"; }
      var enEl = byId("ai-enabled");
      if (enEl) { enEl.checked = enabled; }
      var provEl = byId("ai-provider");
      if (provEl && provider) { provEl.value = provider; }
      var models = data.models || {};
      var endpoints = data.endpoints || {};
      var hw = data.hardware_profile || {};
      var modelVal = data.model || models[provider] || models.ollama || "";
      var visionVal = data.vision_model || models.ollama_vision || "";
      var baseUrl = data.base_url || endpoints[provider] || "";
      var numCtxVal = data.num_ctx || hw.ollama_num_ctx || 8192;
      var keepAlive = data.keep_alive || hw.ollama_keep_alive || "2m";
      if (modelVal && byId("ai-model")) { byId("ai-model").value = modelVal; }
      if (visionVal && byId("ai-vision-model")) { byId("ai-vision-model").value = visionVal; }
      if (baseUrl && byId("ai-base-url")) { byId("ai-base-url").value = baseUrl; }
      if (byId("ai-num-ctx")) { byId("ai-num-ctx").value = String(numCtxVal); }
      if (byId("ai-keep-alive")) { byId("ai-keep-alive").value = String(keepAlive); }
      var reachable = !!(data.active || data.available);
      setText("ai-config-message", enabled ? (provider + (reachable ? " active" : " ready")) : "deterministic only");
      renderAiLabStatus(data);
    }).catch(function () { /* ignore if ai subsystem absent */ });
  }

  function saveAiConfig(overrideBody) {
    var body = overrideBody || {
      mode: byId("ai-mode-select") ? byId("ai-mode-select").value : undefined,
      enabled: byId("ai-enabled") ? !!byId("ai-enabled").checked : false,
      preset: byId("ai-preset") ? byId("ai-preset").value : undefined,
      provider: byId("ai-provider") ? byId("ai-provider").value : "disabled",
      model: byId("ai-model") ? byId("ai-model").value.trim() : "",
      vision_model: byId("ai-vision-model") ? byId("ai-vision-model").value.trim() : "",
      base_url: byId("ai-base-url") ? byId("ai-base-url").value.trim() : "",
      num_ctx: byId("ai-num-ctx") ? Number(byId("ai-num-ctx").value || 8192) : 8192,
      keep_alive: byId("ai-keep-alive") ? byId("ai-keep-alive").value.trim() : "2m"
    };
    var apiKey = (!overrideBody && byId("ai-api-key")) ? byId("ai-api-key").value.trim() : "";
    if (apiKey) { body.api_key = apiKey; }
    setText("ai-config-message", "Saving…");
    api("/api/ai/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (data) {
      if (byId("ai-api-key")) { byId("ai-api-key").value = ""; }
      setText("ai-config-message", "Saved (" + String(data.mode || data.provider || "updated") + ")");
      refreshAiStatus(false);
    }).catch(function (err) {
      setText("ai-config-message", String(err.message || err));
    });
  }

  function runCaseReflection() {
    if (!state.targetId) { showError(new Error("select or start an investigation first")); return; }
    api("/api/investigations/" + encodeURIComponent(state.targetId) + "/reflect", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}"
    }).then(function () {
      return refreshState();
    }).catch(function (err) { showError(err); });
  }

  function analyzeMedia() {
    var url = byId("media-url-input") ? byId("media-url-input").value.trim() : "";
    if (!url) { setText("media-results", "Enter an http(s) media URL first."); return; }
    var useVlm = byId("media-use-vlm") ? !!byId("media-use-vlm").checked : false;
    setText("media-results", "Analyzing media…");
    api("/api/media/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url, use_vlm: useVlm, target_id: state.targetId || null })
    }).then(function (data) {
      setText("media-results", JSON.stringify(data, null, 2));
    }).catch(function (err) {
      setText("media-results", "Error: " + String(err.message || err));
    });
  }

  function updateScopeSummary(payload) {
    var el = byId("scope-policy-summary");
    if (!el || !payload || !payload.investigation) { return; }
    var cfg = payload.investigation.config || {};
    var scope = cfg.scope || {};
    var domains = (scope.allow_domains || []).join(", ") || "unrestricted";
    el.textContent = "Active recon: " + (scope.allow_active_recon ? "enabled" : "disabled") +
      " · allow_domains: " + domains;
  }

  function toolBucketStatus(tool) {
    if (tool && tool.policy_blocked) { return "blocked"; }
    var raw = String((tool && tool.ui_status) || (tool && tool.available ? "ready" : "missing")).toLowerCase();
    if (raw === "blocked") { return "blocked"; }
    if (raw === "missing" || !(tool && tool.available)) { return "missing"; }
    if (raw === "needs_key" || raw === "config_missing") { return "needs_key"; }
    return "ready";
  }

  function renderToolsModal(filterStatus) {
    var list = byId("tools-health-list");
    if (!list) { return; }
    list.textContent = "";
    var tools = (state.toolsData && state.toolsData.tools) || [];
    var targetBucket = filterStatus ? String(filterStatus).toLowerCase() : "";
    var filtered = targetBucket
      ? tools.filter(function (t) { return toolBucketStatus(t) === targetBucket; })
      : tools;
    if (!filtered.length) {
      list.appendChild(make("p", "muted", "No tools match this filter."));
      return;
    }
    filtered.forEach(function (tool) {
      var row = make("div", "tool-row");
      var left = make("div");
      left.appendChild(make("strong", "mono", tool.tool_id || ""));
      if (tool.display_name) {
        left.appendChild(make("span", "muted", " · " + tool.display_name));
      }
      row.appendChild(left);
      var right = make("div", "row");
      if (tool.mode) {
        right.appendChild(make("span", "muted mono", String(tool.mode)));
      }
      var uiSt = toolBucketStatus(tool);
      var badgeCls = "badge CONFIRMED";
      var label = "READY";
      if (uiSt === "blocked") {
        badgeCls = "badge BLOCKED";
        label = "BLOCKED";
      } else if (uiSt === "needs_key") {
        badgeCls = "badge SINGLE_SOURCE_LEAD";
        label = "NEEDS KEY";
      } else if (uiSt === "missing") {
        badgeCls = "badge COLLECTION_FAILURE";
        label = "MISSING";
      }
      if (tool.availability_reason) {
        right.appendChild(make("span", "muted mono", String(tool.availability_reason)));
      }
      right.appendChild(make("span", badgeCls, label));
      row.appendChild(right);
      list.appendChild(row);
    });
  }

  function openToolsModal(filterStatus) {
    var modal = byId("tools-modal");
    if (!modal) { return; }
    modal.hidden = false;
    if (!state.toolsData) {
      setText("tools-health-list", "Loading tools…");
      refreshToolsHealth();
      return;
    }
    renderToolsModal(filterStatus || "");
  }

  function closeToolsModal() {
    var modal = byId("tools-modal");
    if (modal) { modal.hidden = true; }
  }

  function refreshToolsHealth() {
    return api("/api/tools").then(function (data) {
      if (state.authLocked) { return; }
      state.toolsData = data;
      setText("tools-summary-badge", (data.available || 0) + "/" + (data.total || 0));
      setText("tools-count-ready", String(data.ready !== undefined ? data.ready : (data.available || 0)));
      setText("tools-count-blocked", String(data.blocked || 0));
      setText("tools-count-keys", String(data.needs_key || 0));
      setText("tools-count-missing", String(data.missing || 0));
      renderToolsModal("");
    }).catch(function () { setText("tools-health-list", "Tools unavailable. Reopen Tools to retry."); });
  }

  function runDoctorCheck() {
    setText("tools-summary-badge", "checking…");
    api("/api/doctor", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ provision: false })
    }).then(function (data) {
      setText("tools-summary-badge", (data.available || 0) + "/" + (data.total || 0));
      refreshToolsHealth();
    }).catch(function (err) { showError(err); });
  }

  var reviewStates = {
    needs_review: { label: "Needs review", group: "review" },
    review_changes: { label: "Review changes", group: "review" },
    review_report: { label: "Review report", group: "review" },
    ready_to_prepare: { label: "Ready to prepare", group: "ready" },
    check_case: { label: "Check case", group: "attention" },
    in_progress: { label: "In progress", group: "attention" }
  };
  var inboxFilter = "all";
  var casesRequest = 0;
  var inboxDate = new Intl.DateTimeFormat("en-GB", {
    day: "numeric", month: "short", year: "numeric", timeZone: "UTC"
  });
  var inboxTime = new Intl.DateTimeFormat("en-GB", {
    hour: "2-digit", minute: "2-digit", timeZone: "UTC"
  });

  function caseTitle(item) {
    return item.display_title || ("Case " + item.target_id);
  }

  function reviewMeta(item) {
    return Object.prototype.hasOwnProperty.call(reviewStates, item.review_state)
      ? reviewStates[item.review_state] : reviewStates.check_case;
  }

  // A decision and its follow-up read belong to the same case. Invalidate even
  // responses that finished fetching before the browser delivered their body.
  var reviewRequestSeq = 0;
  var reviewController = null;
  var reviewData = null;

  function stopReviewRequest() {
    reviewRequestSeq += 1;
    if (reviewController) { reviewController.abort(); }
    reviewController = null;
    byId("review-content").removeAttribute("aria-busy");
    byId("review-cancel").hidden = true;
    byId("review-refresh").disabled = false;
  }

  function clearReviewContent() {
    reviewData = null;
    byId("review-content").hidden = true;
    byId("review-conflicts").replaceChildren();
    byId("ledger-rows").replaceChildren();
    setText("ledger-count", "");
  }

  function clearReview() {
    stopReviewRequest();
    clearReviewContent();
    byId("ledger-search").value = "";
    byId("ledger-filter").value = "all";
    setText("review-status", "");
    setText("review-refresh", "Refresh");
  }

  function cancelReview() {
    stopReviewRequest();
    setText("review-status", "Review loading cancelled. Retry when you’re ready.");
    setText("review-refresh", "Retry");
    byId("review-refresh").focus();
  }

  function reviewError(err, saving) {
    var prefix = err.status === 404 ? "Case or disagreement not found (404)."
      : err.status === 409 ? "Review conflict (409). Refresh to check the latest case."
      : err.status === 429 ? "Rate limit reached (429). Wait before retrying." : "";
    if (prefix && err.message === "HTTP " + err.status) { return prefix; }
    return (prefix || (saving ? "Could not save the decision." : "Review unavailable.")) + " " + err.message;
  }

  function appendDetails(parent, title, items) {
    if (!Array.isArray(items) || !items.length) { return; }
    var list = make("ul");
    items.forEach(function (item) { list.append(make("li", "", item)); });
    parent.append(make("strong", "", title), list);
  }

  function reviewBadge(snapshot) {
    var meta = reviewMeta(snapshot);
    var badge = make("span", "review-badge " + (meta === reviewStates.check_case ? "check_case" : meta.group), meta.label);
    badge.title = snapshot.review_state;
    return badge;
  }

  function renderReviewStatus(snapshot, error) {
    var banner = byId("review-status");
    var line = make("div", "row");
    banner.replaceChildren(line);
    if (snapshot.review_state) { line.append(reviewBadge(snapshot)); }
    if (error) {
      line.append(make("strong", "", reviewError(error)));
    } else if (snapshot.review_state === "check_case" && !(snapshot.conflict_dispositions || []).length &&
               !(reviewData.claims || []).length) {
      line.append(make("strong", "", "Disagreement count unavailable"));
    } else {
      var open = (snapshot.conflict_dispositions || []).filter(function (c) { return !c.resolved; });
      var excluded = open.filter(function (c) { return c.excluded; }).length;
      var count = open.length + " open disagreement" + (open.length === 1 ? "" : "s");
      line.append(make("strong", "", count));
      if (excluded) { line.append(make("span", "muted", excluded + " excluded from report")); }
    }
    appendDetails(banner, "Integrity issues", snapshot.integrity_issues);
    appendDetails(banner, "Changes since approval", snapshot.stale_reasons);
    if (snapshot.review_state === "check_case") {
      banner.append(make("p", "muted", "Case data may be incomplete. Check the source files and case database before relying on these results."));
    }
  }

  async function loadReview(conflictId, decision) {
    var tid = state.targetId;
    var refresh = byId("review-refresh");
    var content = byId("review-content");
    if (reviewController && (decision || refresh.disabled)) { return; }
    stopReviewRequest();
    if (!tid || state.authLocked) {
      clearReviewContent();
      setText("review-status", state.authLocked ? "Session locked." : "Open a case from the inbox to review its claims.");
      return;
    }
    var request = reviewRequestSeq;
    var base = "/api/investigations/" + encodeURIComponent(tid);
    reviewController = new AbortController();
    var signal = reviewController.signal;
    function current() {
      return request === reviewRequestSeq && tid === state.targetId && !state.authLocked;
    }
    content.setAttribute("aria-busy", "true");
    var saving = !!decision;
    try {
      if (saving) {
        // Cancelling a read is safe. A submitted decision may already be on disk.
        refresh.disabled = true;
        decision.feedback.textContent = "Saving decision…";
        decision.feedback.focus({ preventScroll: true });
        byId("review-conflicts").querySelectorAll("fieldset").forEach(function (group) { group.disabled = true; });
        var result = await api(base + decision.path, {
          method: decision.body ? "POST" : "DELETE",
          headers: decision.body ? { "Content-Type": "application/json" } : {},
          body: decision.body ? JSON.stringify(decision.body) : undefined,
          signal: signal
        });
        if (!current()) { return; }
        if (result && result.status === "error") { throw new Error(result.errors || "Decision rejected."); }
        saving = false;
        state.payload = null;
        refreshCases();
        refresh.disabled = false;
        refresh.focus({ preventScroll: true });
      }
      clearInspector();
      setText("inspector-title", "Choose Inspect evidence on a claim.");
      clearReviewContent();
      setText("review-status", "Loading case review…");
      refresh.textContent = "Refresh";
      byId("review-cancel").hidden = false;
      var data = await api(base + "/review", { signal: signal });
      if (!current()) { return; }
      if (!data || !data.snapshot || !data.snapshot.review_state || data.status === "error" ||
          (data.target_id && data.target_id !== tid) || (data.snapshot.target_id && data.snapshot.target_id !== tid)) {
        throw new Error("No matching review snapshot was returned.");
      }
      reviewData = data;
      renderReviewStatus(data.snapshot);
      if (data.snapshot.run_status) { setStatus(data.snapshot.run_status); }
      var heading = renderConflicts(data, conflictId);
      renderLedger();
      content.hidden = false;
      if (heading) {
        heading.focus({ preventScroll: true });
        heading.scrollIntoView({ block: "nearest" });
      } else if (conflictId) {
        byId("review-heading").focus();
      }
    } catch (err) {
      if (!current() || signal.aborted) { return; }
      if (saving) {
        byId("review-conflicts").querySelectorAll("fieldset").forEach(function (group) { group.disabled = false; });
        decision.feedback.textContent = reviewError(err, true);
        decision.button.focus();
      } else {
        clearReviewContent();
        var payload = err.payload || {};
        var snapshot = payload.snapshot || (payload.detail && payload.detail.snapshot);
        if (!snapshot) {
          var item = state.casesList.find(function (row) { return row.target_id === tid; });
          if (item && item.review_state === "check_case") {
            snapshot = { review_state: item.review_state, integrity_issues: item.error_detail ? [item.error_detail] : [] };
          }
        }
        renderReviewStatus(snapshot || {}, err);
        refresh.textContent = "Retry";
        refresh.focus();
      }
    } finally {
      if (current()) {
        reviewController = null;
        content.removeAttribute("aria-busy");
        refresh.disabled = false;
        if (document.activeElement === byId("review-cancel")) { refresh.focus(); }
        byId("review-cancel").hidden = true;
      }
    }
  }

  function reviewFact(list, label, value, cls) {
    var row = make("div");
    row.append(make("dt", "", label), make("dd", cls, value === undefined || value === null || value === "" ? "Not recorded" : value));
    list.append(row);
  }

  function distinctValues(records, key) {
    return Array.from(new Set(records.map(function (record) { return record[key]; }).filter(Boolean)));
  }

  function claimSupport(claim) {
    var explanation = claim.assessment_explanation || {};
    var records = claim.contributing_records || [];
    var origins = claim.independent_origins || explanation.independent_sources || [];
    var count = claim.canonical_origin_count ?? origins.length;
    var support = make("div", "claim-support");
    var byOrigin = new Map();
    records.forEach(function (record) {
      var key = record.canonical_origin;
      if (!byOrigin.has(key)) { byOrigin.set(key, []); }
      byOrigin.get(key).push(record);
    });
    var direct = 0;
    var indirect = 0;
    var pairs = make("ul", "claim-origins");
    origins.forEach(function (origin) {
      var group = byOrigin.get(origin) || [];
      var basis = (explanation.directness_by_origin || {})[origin];
      if (!basis && group.length) {
        var known = group.filter(function (r) { return r.directness_basis !== "unknown"; });
        if (known.length && known.every(function (r) { return r.direct === true; })) { basis = "direct"; }
        if (known.length && known.every(function (r) { return r.direct === false; })) { basis = "indirect"; }
      }
      if (basis === "direct") { direct += 1; }
      if (basis === "indirect") { indirect += 1; }
      var line = make("li");
      var tools = distinctValues(group, "source_tool");
      line.append(make("span", "mono", origin));
      if (tools.length) { line.append(make("span", "muted", " · " + tools.join(", "))); }
      pairs.append(line);
    });
    var summary = make("div", "row");
    var unknown = count - direct - indirect;
    summary.append(make("strong", "", count + " distinct origin" + (count === 1 ? "" : "s")),
      make("span", "muted", direct + " direct · " + indirect + " indirect" + (unknown > 0 ? " · " + unknown + " unknown" : "")));
    support.append(summary, pairs);
    var facts = make("dl", "review-facts");
    var other = records.filter(function (record) { return !origins.includes(record.canonical_origin); });
    if (other.length) { reviewFact(facts, "Other contributing tools", distinctValues(other, "source_tool").join(", ")); }
    reviewFact(facts, "Directness basis", distinctValues(records, "directness_basis").join(", "));
    reviewFact(facts, "Reliability basis", distinctValues(records, "reliability_basis").join(", "));
    support.append(facts);
    return support;
  }

  function assessmentFacts(claim) {
    var info = claim.assessment_explanation || {};
    var facts = make("dl", "review-facts assessment");
    if (claim.legacy_assessment || (info.status && info.status !== claim.status) ||
        (info.confidence != null && info.confidence !== claim.confidence)) {
      var result = [info.display_label || info.status, info.confidence].filter(function (value) { return value != null; });
      reviewFact(facts, "Current policy " + (info.policy_version || claim.assessment_policy_version || "unknown"), result.join(" · "));
    }
    if (info.rule) { reviewFact(facts, "Rule", info.rule.replaceAll("_", " ")); }
    if (info.reason) { reviewFact(facts, "Reason", info.reason); }
    if (info.rationale) { reviewFact(facts, "Rationale", info.rationale); }
    if (info.eligibility_met != null || info.eligibility_reason) {
      var eligible = info.eligibility_met == null ? "" : info.eligibility_met ? "Met" : "Not met";
      var reason = (info.eligibility_reason || "").replaceAll("_", " ");
      reviewFact(facts, "Corroboration eligibility", [eligible, reason].filter(Boolean).join(" · "));
    }
    if (info.qualifying_sources && info.qualifying_sources.length) {
      reviewFact(facts, "Qualifying origins", info.qualifying_sources.join(", "));
    }
    Object.entries(info.non_qualifying_reasons || {}).forEach(function (entry) {
      reviewFact(facts, "Does not qualify", entry.join(" · "));
    });
    if (!facts.childElementCount) { reviewFact(facts, "Assessment explanation", null); }
    return facts;
  }

  function artifactNotice(availability) {
    switch (availability) {
      case "available":
      case "exact_match": return "";
      case "metadata_only": return "Only metadata was recorded. Raw file contents are unavailable.";
      case "missing_file": return "The evidence file is missing. Its raw contents cannot be shown.";
      case "hash_mismatch":
      case "changed_bytes": return "File bytes differ from the recorded hash. The file contents are withheld.";
      case "path_outside_case": return "The file is outside this case. Its contents are unavailable.";
      default: return "File availability is unknown. Raw contents are unavailable.";
    }
  }

  function reviewEvidence(claim) {
    var body = document.createDocumentFragment();
    var records = claim.contributing_records || [];
    var refs = claim.artifact_refs || [];
    body.append(make("p", "mono muted", claim.claim_id));
    records.forEach(function (record, index) {
      var section = make("div", "evidence-item");
      var facts = make("dl", "review-facts");
      reviewFact(facts, "Source tool", record.source_tool);
      reviewFact(facts, "Canonical origin", record.canonical_origin);
      reviewFact(facts, "Artifact ID", record.artifact_id, "mono");
      reviewFact(facts, "Reliability", record.reliability);
      reviewFact(facts, "Reliability basis", record.reliability_basis);
      reviewFact(facts, "Direct", record.direct == null ? null : record.direct ? "Yes" : "No");
      reviewFact(facts, "Directness basis", record.directness_basis);
      if (record.observed_at) { reviewFact(facts, "Observed", record.observed_at); }
      reviewFact(facts, "Recorded snippet", record.snippet, "evidence-snippet mono");
      section.append(make("strong", "", "Contributing record " + (index + 1)), facts);
      body.append(section);
    });
    if (!records.length) { body.append(make("p", "muted", "No contributing records were supplied.")); }
    refs.forEach(function (ref, index) {
      var section = make("div", "evidence-item");
      var facts = make("dl", "review-facts");
      reviewFact(facts, "Artifact ID", ref.artifact_id, "mono");
      reviewFact(facts, "Source tool", ref.source_tool);
      reviewFact(facts, "Availability", ref.availability);
      reviewFact(facts, "Transformation", ref.transformation);
      reviewFact(facts, "Recorded SHA-256", ref.recorded_sha256, "mono recorded-digest");
      reviewFact(facts, "Byte match", ref.byte_match == null ? null : ref.byte_match ? "Yes" : "No");
      section.append(make("strong", "", "Artifact " + (index + 1)), facts);
      var notice = artifactNotice(ref.availability);
      if (notice) { section.append(make("p", "evidence-notice", notice)); }
      body.append(section);
    });
    if (!refs.length) { body.append(make("p", "muted", "No artifact references were supplied.")); }
    return body;
  }

  function evidenceDisclosure(claim, ledger) {
    var details = make("details", "claim-evidence");
    var summary = make("summary", "", "Inspect evidence");
    details.append(summary);
    details.addEventListener("toggle", function () {
      if (!details.open || !details.isConnected || !reviewData) { return; }
      if (details.childElementCount === 1) {
        var body = make("div", "evidence-body");
        if (ledger) { body.append(claimSupport(claim), assessmentFacts(claim)); }
        body.append(reviewEvidence(claim));
        details.append(body);
      }
      setText("inspector-title", claim.subject_label + " · " + claim.predicate + " · " + claim.object_display);
      setText("epistemic-badge", claim.status);
      byId("epistemic-badge").className = "badge " + claim.status;
      byId("inspector-claims").replaceChildren(reviewEvidence(claim));
      byId("inspector").scrollTop = 0;
      if (window.innerWidth > 1040) {
        byId("workbench").classList.remove("rail-right-collapsed");
        syncRailButtons();
      }
    });
    return details;
  }

  function claimPanel(claim, label) {
    var ledger = !label;
    var panel = make(ledger ? "article" : "section", ledger ? "ledger-claim" : "claim-side");
    var info = claim.assessment_explanation || {};
    var top = make("div", "row");
    top.append(make("h3", "", label || (claim.subject_label + " · " + claim.predicate)),
      make("span", "badge " + claim.status, claim.status));
    if (claim.legacy_assessment) { top.append(make("span", "legacy-badge", "Legacy assessment")); }
    if (ledger && claim.excluded_from_report) {
      top.append(make("span", "review-badge", claim.exclusion_reason === "internal_predicate" ? "Internal · excluded" : "Excluded from report"));
    }
    var confidence = Number.isFinite(claim.confidence) ? claim.confidence.toFixed(3) : "not recorded";
    var policy = claim.assessment_policy_version || claim.policy_version || info.policy_version || reviewData.snapshot.assessment_policy_version;
    panel.append(top, make("p", "claim-value", claim.object_display ?? "Value unavailable"),
      make("p", "claim-meta", "Stored confidence " + confidence + " · Assessment policy " + (policy || "unknown")));
    if (ledger) {
      var count = claim.canonical_origin_count ?? (claim.independent_origins || []).length;
      var basis = distinctValues(claim.contributing_records || [], "reliability_basis").join(", ");
      var direct = claim.direct == null ? "Directness unknown" : claim.direct ? "Direct" : "Indirect";
      panel.append(make("p", "claim-meta", count + " distinct origin" + (count === 1 ? "" : "s") +
        " · " + direct + " · Reliability basis " + (basis || "not recorded")));
    } else {
      panel.append(claimSupport(claim), assessmentFacts(claim));
    }
    panel.append(evidenceDisclosure(claim, ledger));
    return panel;
  }

  function renderLedger() {
    var claims = (reviewData && reviewData.claims) || [];
    var query = byId("ledger-search").value.trim().toLowerCase();
    var filter = byId("ledger-filter").value;
    var rows = document.createDocumentFragment();
    claims.forEach(function (claim) {
      if ((filter === "legacy" && !claim.legacy_assessment) ||
          (filter === "direct" && claim.direct !== true) ||
          (filter === "indirect" && claim.direct !== false) ||
          (filter === "excluded" && !claim.excluded_from_report)) { return; }
      if (query) {
        var terms = [claim.claim_id, claim.subject_label, claim.predicate, claim.object_display, claim.status,
          claim.assessment_policy_version, (claim.independent_origins || []).join(" ")];
        (claim.contributing_records || []).forEach(function (r) { terms.push(r.source_tool, r.canonical_origin, r.artifact_id); });
        if (!terms.join(" ").toLowerCase().includes(query)) { return; }
      }
      rows.append(claimPanel(claim));
    });
    setText("ledger-count", rows.childElementCount + " of " + claims.length + (claims.length === 1 ? " claim" : " claims"));
    if (!rows.childElementCount) {
      rows.append(make("p", "muted", claims.length ? "No claims match these filters." : "No claims are available for this case."));
    }
    byId("ledger-rows").replaceChildren(rows);
  }

  function conflictActions(conflict, exclusion, index) {
    var id = conflict.contradiction_id;
    var box = make("div", "conflict-actions");
    var feedback = make("p", "decision-feedback");
    feedback.tabIndex = -1;
    feedback.setAttribute("role", "alert");
    function submit(button, path, body) {
      if (!button.isConnected || button.disabled) { return; }
      var revision = reviewData && reviewData.snapshot && reviewData.snapshot.decisions_revision;
      if (path.indexOf("/review/exclusions") === 0 && Number.isInteger(revision)) {
        if (body) { body.expected_revision = revision; }
        else { path += "?expected_revision=" + revision; }
      }
      loadReview(id, { button: button, path: path, body: body, feedback: feedback });
    }
    if (conflict.excluded || exclusion) {
      var decision = exclusion || conflict;
      var recorded = make("fieldset", "recorded-decision");
      var facts = make("dl", "review-facts");
      reviewFact(facts, "Reason", decision.reason || conflict.exclusion_reason);
      reviewFact(facts, "Recorded at", decision.recorded_at);
      reviewFact(facts, "Excluded claims", (decision.excluded_claim_ids || [conflict.claim_a, conflict.claim_b]).join(", "), "mono");
      var restore = make("button", "secondary", "Restore to report");
      restore.type = "button";
      restore.addEventListener("click", function () {
        submit(restore, "/review/exclusions/" + encodeURIComponent(id));
      });
      recorded.append(make("legend", "", conflict.resolved ? "Previous reporting exclusion" : "Reporting exclusion"),
        facts, restore);
      box.append(recorded, feedback);
      return box;
    }

    var paths = make("div", "review-split decision-paths");
    var reporting = make("fieldset");
    var reasonLabel = make("label", "", "Reason for exclusion (required)");
    var reason = make("textarea");
    reason.rows = 2;
    reason.required = true;
    reason.maxLength = 1000;
    reason.id = "exclusion-reason-" + index;
    reasonLabel.htmlFor = reason.id;
    var error = make("p", "decision-feedback");
    error.id = reason.id + "-error";
    error.setAttribute("role", "alert");
    reason.setAttribute("aria-describedby", error.id);
    reason.addEventListener("input", function () {
      if (reason.value.trim()) {
        reason.removeAttribute("aria-invalid");
        error.textContent = "";
      }
    });
    var exclude = make("button", "secondary", "Exclude from report");
    exclude.type = "button";
    exclude.addEventListener("click", function () {
      if (!reason.value.trim()) {
        error.textContent = "Enter a reason for excluding both claims.";
        reason.setAttribute("aria-invalid", "true");
        reason.focus();
        return;
      }
      submit(exclude, "/review/exclusions", { contradiction_id: id, reason: reason.value.trim() });
    });
    reporting.append(make("legend", "", "Reporting choice only"),
      make("p", "muted", "Omit both claims from the report. Both records stay in the case graph. This does not decide which claim is true."),
      reasonLabel, reason, error, exclude);

    var adjudication = make("fieldset");
    var choices = make("div", "row winner-choices");
    var noteLabel = make("label", "", "Resolution note (optional)");
    var note = make("textarea");
    note.rows = 2;
    note.maxLength = 1000;
    note.id = "resolution-note-" + index;
    noteLabel.htmlFor = note.id;
    var resolve = make("button", "", "Resolve conflict");
    resolve.type = "button";
    resolve.disabled = true;
    [conflict.claim_a, conflict.claim_b].forEach(function (claimId, side) {
      var label = make("label");
      var radio = make("input");
      radio.type = "radio";
      radio.name = "winning-claim-" + index;
      radio.value = claimId;
      radio.checked = false;
      radio.addEventListener("change", function () { resolve.disabled = !choices.querySelector("input:checked"); });
      label.append(radio, side === 0 ? "Select Claim A" : "Select Claim B");
      choices.append(label);
    });
    resolve.addEventListener("click", function () {
      var winner = choices.querySelector("input:checked");
      if (!winner) { return; }
      submit(resolve, "/contradictions/" + encodeURIComponent(id) + "/resolve",
        { winning_claim_id: winner.value, note: note.value.trim() });
    });
    adjudication.append(make("legend", "", "Factual resolution"),
      make("p", "muted", "Choose the claim supported by the evidence."), choices, noteLabel, note, resolve);
    paths.append(reporting, adjudication);
    box.append(paths, feedback);
    return box;
  }

  function renderConflicts(data, focusId) {
    var claims = new Map((data.claims || []).map(function (claim) { return [claim.claim_id, claim]; }));
    var exclusions = new Map((data.snapshot.excluded_conflicts || []).map(function (decision) {
      return [decision.contradiction_id, decision];
    }));
    var cards = document.createDocumentFragment();
    var focus = null;
    (data.snapshot.conflict_dispositions || []).forEach(function (conflict, index) {
      var id = conflict.contradiction_id;
      var a = claims.get(conflict.claim_a);
      var b = claims.get(conflict.claim_b);
      var subject = a || b || conflict;
      var exclusion = exclusions.get(id);
      var excluded = conflict.excluded || exclusion;
      var card = make("article", "conflict-card");
      card.dataset.contradictionId = id;
      var head = make("div", "conflict-head");
      var title = make("h2", "", [subject.predicate, subject.subject_label].filter(Boolean).join(" · ") || "Disagreement");
      title.tabIndex = -1;
      title.id = "conflict-heading-" + index;
      card.setAttribute("aria-labelledby", title.id);
      if (focusId === id) { focus = title; }
      var status = conflict.resolved ? "Resolved" : excluded ? "Excluded from report" : "Open disagreement";
      var tone = conflict.resolved ? "ready" : excluded ? "" : "review";
      head.append(title, make("span", "review-badge " + tone, status), make("span", "mono muted", id));
      var split = make("div", "review-split");
      split.append(a ? claimPanel(a, "Claim A") : make("p", "claim-side", "Claim A unavailable · " + conflict.claim_a),
        b ? claimPanel(b, "Claim B") : make("p", "claim-side", "Claim B unavailable · " + conflict.claim_b));
      card.append(head, split);
      if (conflict.resolved) {
        var winner = conflict.winning_claim_id;
        var label = winner === conflict.claim_a ? "Claim A" : winner === conflict.claim_b ? "Claim B" : "Claim";
        var resolution = make("div", "conflict-resolution");
        resolution.append(make("strong", "", winner ? label + " selected" : "Resolved without a recorded winner"));
        if (winner) { resolution.append(make("span", "mono", " · " + winner)); }
        if (conflict.resolution_note) { resolution.append(make("p", "", conflict.resolution_note)); }
        card.append(resolution);
      }
      if (excluded || (!conflict.resolved && a && b)) {
        card.append(conflictActions(conflict, exclusion, index));
      } else if (!conflict.resolved) {
        card.append(make("p", "evidence-notice", "Both claims are needed to review this disagreement."));
      }
      cards.append(card);
    });
    byId("review-conflicts").replaceChildren(cards);
    return focus;
  }

  function syncBreadcrumb() {
    var crumb = byId("case-breadcrumb");
    var item = state.casesList.find(function (row) { return row.target_id === state.targetId; });
    crumb.hidden = byId("workspace-view").hidden || !state.targetId;
    crumb.textContent = crumb.hidden ? "" : (item ? caseTitle(item) : state.targetId);
    crumb.title = crumb.textContent;
  }

  function showWorkspace() {
    var entering = byId("workspace-view").hidden;
    byId("inbox-view").hidden = true;
    byId("workspace-view").hidden = false;
    byId("workbench").classList.add("in-workspace");
    byId("nav-cases").removeAttribute("aria-current");
    syncBreadcrumb();
    if (entering) {
      if (!state.toolsData) { refreshToolsHealth(); }
      refreshAiStatus(false);
      window.scrollTo(0, 0);
      byId("back-to-inbox").focus({ preventScroll: true });
    }
  }

  function showInbox() {
    clearReview();
    clearDelivery(false);
    if (byId("tab-review").classList.contains("active")) { clearInspector(); }
    if (state.source) { state.source.close(); state.source = null; }
    byId("workspace-view").hidden = true;
    byId("inbox-view").hidden = false;
    byId("workbench").classList.remove("in-workspace");
    byId("nav-cases").setAttribute("aria-current", "page");
    syncBreadcrumb();
    clearError();
    window.scrollTo(0, 0);
    byId("inbox-heading").focus({ preventScroll: true });
    if (!state.authLocked) { return refreshCases(); }
  }

  function openCaseFromInbox(targetId, suggestedState) {
    return selectCaseById(targetId, suggestedState === "ready_to_prepare" ? "dossier" : "review", suggestedState);
  }

  function selectCaseById(tid, tab, suggestedState) {
    if (!tid || state.authLocked) { return; }
    if (state.source) { state.source.close(); state.source = null; }
    clearError();
    state.targetId = tid;
    clearCaseViews();
    setText("target-label", tid);
    var item = state.casesList.find(function (row) { return row.target_id === tid; });
    setStatus(item ? item.run_status : "loading");
    byId("case-select").value = tid;
    renderCasesList();
    updateDownloads();
    if (window.innerWidth <= 960) {
      byId("workbench").classList.add("rail-left-collapsed");
      syncRailButtons();
    }
    if (tab === "dossier") { return activateTab("dossier"); }
    if (tab === "review") {
      if (suggestedState === "check_case") { setStatus("check case"); }
      return activateTab("review");
    }
    return activateTab("overview");
  }

  function matchesCase(item, query) {
    return !query || caseTitle(item).toLowerCase().includes(query) || item.target_id.toLowerCase().includes(query);
  }

  function renderCasesList() {
    var query = byId("case-filter").value.trim().toLowerCase();
    var list = document.createDocumentFragment();
    state.casesList.forEach(function (item) {
      if (!matchesCase(item, query)) { return; }
      var btn = make("button", "case-item" + (item.target_id === state.targetId ? " active" : ""));
      btn.type = "button";
      var meta = canonicalStatusMeta(item.run_status);
      btn.append(make("span", "case-item-title", caseTitle(item)),
        make("span", "case-item-sub mono", item.target_id),
        make("span", "badge " + meta.badgeClass, meta.label));
      btn.addEventListener("click", function () { openCaseFromInbox(item.target_id, item.review_state); });
      list.appendChild(btn);
    });
    if (!list.childElementCount) {
      list.appendChild(make("div", "muted", query ? "No matching cases." : "No cases yet."));
    }
    byId("case-list").replaceChildren(list);
  }

  function inboxTimestamp(iso) {
    var date = new Date(iso);
    if (!iso || !Number.isFinite(date.getTime())) { return make("span", "muted", "Unavailable"); }
    var time = make("time", "", inboxDate.format(date));
    time.dateTime = iso;
    time.title = iso;
    time.appendChild(make("span", "inbox-clock", inboxTime.format(date) + " UTC"));
    return time;
  }

  function inboxRow(item, meta) {
    var row = make("tr", "inbox-row");
    var title = caseTitle(item);
    var identity = make("th");
    identity.scope = "row";
    identity.append(make("span", "inbox-title", title), make("span", "mono inbox-id", item.target_id));

    var status = make("td");
    var line = make("div", "inbox-status");
    var count = item.open_conflict_count;
    var conflicts = make("span", "inbox-conflicts");
    conflicts.append(make("span", "mono", count), count === 1 ? " open conflict" : " open conflicts");
    var tone = meta === reviewStates.check_case ? "check_case" : meta.group;
    line.append(make("span", "review-badge " + tone, meta.label), conflicts);
    var claims = make("span", "inbox-claims");
    claims.append(make("span", "mono", item.reportable_claim_count), " reportable · ",
      make("span", "mono", item.stored_claim_count), " stored");
    status.append(line, claims);

    var updated = make("td", "inbox-updated");
    updated.appendChild(inboxTimestamp(item.last_meaningful_update));
    var action = make("td");
    var label = item.next_action || "Open case";
    var button = make("button", "inbox-action", label);
    button.type = "button";
    button.setAttribute("aria-label", label + " — " + title);
    action.appendChild(button);
    row.append(identity, status, updated, action);
    // Native button activation bubbles here for both keyboard and pointer input.
    row.addEventListener("click", function () { openCaseFromInbox(item.target_id, item.review_state); });
    return row;
  }

  function inboxSubtitle(counts, checks) {
    if (counts.review) {
      return counts.review === 1 ? "1 case needs review." : counts.review + " cases need review.";
    }
    if (checks) { return checks === 1 ? "1 case needs an integrity check." : checks + " cases need an integrity check."; }
    if (counts.ready) {
      return counts.ready === 1 ? "1 case is ready to prepare." : counts.ready + " cases are ready to prepare.";
    }
    return counts.all === 1 ? "1 case is in progress." : counts.all + " cases are in progress.";
  }

  function renderInbox() {
    var query = byId("inbox-search").value.trim().toLowerCase();
    var counts = { all: 0, review: 0, ready: 0, attention: 0 };
    var checks = 0;
    var next = null;
    var rows = document.createDocumentFragment();
    state.casesList.forEach(function (item) {
      if (!matchesCase(item, query)) { return; }
      var meta = reviewMeta(item);
      counts.all += 1;
      counts[meta.group] += 1;
      if (meta === reviewStates.check_case) { checks += 1; }
      if (inboxFilter !== "all" && inboxFilter !== meta.group) { return; }
      if (!next && meta.group === "review") { next = item; }
      rows.appendChild(inboxRow(item, meta));
    });
    document.querySelectorAll(".inbox-filters button").forEach(function (button) {
      var key = button.dataset.filter;
      button.setAttribute("aria-pressed", String(key === inboxFilter));
      button.querySelector(".mono").textContent = counts[key];
    });
    var total = state.casesList.length;
    var visible = rows.childElementCount;
    byId("inbox-rows").replaceChildren(rows);
    byId("inbox-toolbar").hidden = !total;
    byId("inbox-table").hidden = !visible;
    byId("inbox-empty").hidden = !!total || state.authLocked;
    byId("inbox-no-match").hidden = !total || !!visible;
    byId("inbox-refresh").hidden = state.authLocked;
    var resume = byId("inbox-resume");
    resume.hidden = !next;
    resume.onclick = next ? function () { openCaseFromInbox(next.target_id, next.review_state); } : null;
    var caption = (visible === total ? "" : "Showing " + visible + " of ") + total + (total === 1 ? " case" : " cases");
    setText("inbox-caption", state.authLocked ? "" : caption);
    setText("inbox-subtitle", state.authLocked ? "Unlock the workbench to view cases."
      : !total ? "Your investigations will appear here."
      : query ? "Search results for case titles and IDs." : inboxSubtitle(counts, checks));
  }

  function syncCaseSearch(value) {
    byId("inbox-search").value = value;
    byId("case-filter").value = value;
    renderInbox();
    renderCasesList();
  }

  function resetInboxFilters() {
    inboxFilter = "all";
    syncCaseSearch("");
    byId("inbox-search").focus();
  }

  function refreshCases() {
    if (state.authLocked) { return Promise.resolve(); }
    var request = ++casesRequest;
    byId("inbox-view").setAttribute("aria-busy", "true");
    byId("inbox-refresh").disabled = true;
    return api("/api/investigations/summaries").then(function (data) {
      if (request !== casesRequest || state.authLocked) { return; }
      if (!data || !Array.isArray(data.cases)) { throw new Error("Missing case summaries"); }
      state.casesList = data.cases;
      renderInbox();
      renderCasesList();
      syncBreadcrumb();
      ["case-select", "diff-target-select"].forEach(function (selId, idx) {
        var sel = byId(selId);
        var cur = idx === 0 ? state.targetId : sel.value;
        var options = document.createDocumentFragment();
        options.appendChild(selectOption(idx === 0 ? "— current / new —" : "Diff against case…", ""));
        state.casesList.forEach(function (item) {
          var opt = selectOption(caseTitle(item) + " · " + item.target_id, item.target_id);
          opt.selected = item.target_id === cur;
          options.appendChild(opt);
        });
        sel.replaceChildren(options);
      });
    }).catch(function () {
      if (request !== casesRequest || state.authLocked) { return; }
      byId("inbox-empty").hidden = true;
      byId("inbox-refresh").hidden = false;
      setText("inbox-subtitle", "Unable to refresh cases. Try again.");
      setText("inbox-caption", state.casesList.length ? "Showing the last available results." : "Cases unavailable");
    }).finally(function () {
      if (request !== casesRequest) { return; }
      byId("inbox-view").removeAttribute("aria-busy");
      byId("inbox-refresh").disabled = false;
    });
  }

  function isSafeHref(rawUrl) {
    var cleaned = String(rawUrl || "").replace(/[\u0000-\u001f\u007f]/g, "").trim();
    if (!cleaned || !/^(https?:|mailto:)/i.test(cleaned)) {
      return null;
    }
    try {
      var parsed = new URL(cleaned);
      var proto = String(parsed.protocol || "").toLowerCase();
      if (proto === "http:" || proto === "https:" || proto === "mailto:") {
        return parsed.href;
      }
    } catch (err) {
      return null;
    }
    return null;
  }

  var EPISTEMIC_BADGES = {
    CONFIRMED: true, CORROBORATED: true, SINGLE_SOURCE_LEAD: true,
    HYPOTHESIS: true, CONTRADICTED: true, COLLECTION_FAILURE: true, AI_INFERRED: true
  };

  function appendInlineMarkdown(parent, text) {
    var src = String(text || "");
    var pos = 0;
    var tokenRe = /(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\([^)]+\)|(?<![A-Za-z0-9_])_[^_\s][^_]*?_(?![A-Za-z0-9_]))/g;
    var match;
    while ((match = tokenRe.exec(src)) !== null) {
      if (match.index > pos) {
        parent.appendChild(document.createTextNode(src.slice(pos, match.index)));
      }
      var tok = match[0];
      if (tok.charAt(0) === "`" && tok.charAt(tok.length - 1) === "`") {
        parent.appendChild(make("code", "", tok.slice(1, -1)));
      } else if (tok.slice(0, 2) === "**" && tok.slice(-2) === "**") {
        var innerBold = tok.slice(2, -2);
        if (EPISTEMIC_BADGES[innerBold]) {
          parent.appendChild(make("span", "badge " + innerBold, innerBold));
        } else {
          parent.appendChild(make("strong", "", innerBold));
        }
      } else if (tok.charAt(0) === "[" && tok.indexOf("](") !== -1) {
        var splitAt = tok.indexOf("](");
        var label = tok.slice(1, splitAt);
        var hrefRaw = tok.slice(splitAt + 2, -1);
        var safeHref = isSafeHref(hrefRaw);
        if (safeHref) {
          var anchor = document.createElement("a");
          anchor.setAttribute("href", safeHref);
          anchor.setAttribute("target", "_blank");
          anchor.setAttribute("rel", "noopener noreferrer");
          anchor.textContent = label;
          parent.appendChild(anchor);
        } else {
          parent.appendChild(document.createTextNode(label));
        }
      } else if (tok.charAt(0) === "_" && tok.charAt(tok.length - 1) === "_") {
        parent.appendChild(make("em", "", tok.slice(1, -1)));
      } else {
        parent.appendChild(document.createTextNode(tok));
      }
      pos = tokenRe.lastIndex;
    }
    if (pos < src.length) {
      parent.appendChild(document.createTextNode(src.slice(pos)));
    }
  }

  function splitTableCells(line) {
    var trimmed = line.trim();
    if (trimmed.charAt(0) === "|") { trimmed = trimmed.slice(1); }
    if (trimmed.charAt(trimmed.length - 1) === "|") { trimmed = trimmed.slice(0, -1); }
    return trimmed.split("|").map(function (c) { return c.trim(); });
  }

  function renderMarkdownSafe(mdText, container) {
    if (!container) { return; }
    while (container.firstChild) { container.removeChild(container.firstChild); }
    var lines = String(mdText || "").replace(/\r\n/g, "\n").split("\n");
    var i = 0;
    while (i < lines.length) {
      var line = lines[i];
      var trimmed = line.trim();
      if (!trimmed) { i += 1; continue; }

      if (trimmed.slice(0, 3) === "```") {
        var codeLines = [];
        i += 1;
        while (i < lines.length && lines[i].trim().slice(0, 3) !== "```") {
          codeLines.push(lines[i]);
          i += 1;
        }
        i += 1;
        var pre = document.createElement("pre");
        pre.appendChild(make("code", "", codeLines.join("\n")));
        container.appendChild(pre);
        continue;
      }

      if (/^---+$/.test(trimmed)) {
        container.appendChild(document.createElement("hr"));
        i += 1;
        continue;
      }

      var hMatch = /^(#{1,4})\s+(.*)$/.exec(trimmed);
      if (hMatch) {
        var hEl = document.createElement("h" + hMatch[1].length);
        appendInlineMarkdown(hEl, hMatch[2]);
        container.appendChild(hEl);
        i += 1;
        continue;
      }

      if (trimmed.charAt(0) === ">") {
        var bq = document.createElement("blockquote");
        var bqLines = [];
        while (i < lines.length && lines[i].trim().charAt(0) === ">") {
          bqLines.push(lines[i].trim().replace(/^>\s?/, ""));
          i += 1;
        }
        appendInlineMarkdown(bq, bqLines.join(" "));
        container.appendChild(bq);
        continue;
      }

      if (trimmed.charAt(0) === "|" && i + 1 < lines.length && /^\s*\|?\s*[:\-| ]+\s*$/.test(lines[i + 1])) {
        var headers = splitTableCells(trimmed);
        i += 2;
        var table = document.createElement("table");
        var thead = document.createElement("thead");
        var htr = document.createElement("tr");
        headers.forEach(function (cell) {
          var th = document.createElement("th");
          appendInlineMarkdown(th, cell);
          htr.appendChild(th);
        });
        thead.appendChild(htr);
        table.appendChild(thead);
        var tbody = document.createElement("tbody");
        while (i < lines.length && lines[i].trim().charAt(0) === "|") {
          var rowCells = splitTableCells(lines[i]);
          var tr = document.createElement("tr");
          for (var c = 0; c < headers.length; c += 1) {
            var td = document.createElement("td");
            appendInlineMarkdown(td, rowCells[c] || "");
            tr.appendChild(td);
          }
          tbody.appendChild(tr);
          i += 1;
        }
        table.appendChild(tbody);
        container.appendChild(table);
        continue;
      }

      if (/^\s*[-*]\s+/.test(line)) {
        var ul = document.createElement("ul");
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          var li = document.createElement("li");
          if (/^\s{2,}[-*]\s+/.test(lines[i])) {
            li.style.marginLeft = "16px";
          }
          appendInlineMarkdown(li, lines[i].replace(/^\s*[-*]\s+/, ""));
          ul.appendChild(li);
          i += 1;
        }
        container.appendChild(ul);
        continue;
      }

      if (/^\s*\d+\.\s+/.test(line)) {
        var ol = document.createElement("ol");
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          var oli = document.createElement("li");
          appendInlineMarkdown(oli, lines[i].replace(/^\s*\d+\.\s+/, ""));
          ol.appendChild(oli);
          i += 1;
        }
        container.appendChild(ol);
        continue;
      }

      var para = document.createElement("p");
      var paraLines = [];
      while (
        i < lines.length && lines[i].trim() &&
        !/^(#{1,4})\s+/.test(lines[i].trim()) &&
        lines[i].trim().charAt(0) !== ">" &&
        lines[i].trim().charAt(0) !== "|" &&
        !/^\s*[-*]\s+/.test(lines[i]) &&
        !/^\s*\d+\.\s+/.test(lines[i]) &&
        lines[i].trim().slice(0, 3) !== "```"
      ) {
        paraLines.push(lines[i].trim());
        i += 1;
      }
      appendInlineMarkdown(para, paraLines.join(" "));
      container.appendChild(para);
    }
  }

  function setDossierMode(mode) {
    var rendered = byId("dossier-rendered");
    var raw = byId("dossier-text");
    var btnR = byId("dossier-mode-rendered");
    var btnRaw = byId("dossier-mode-raw");
    var isRaw = mode === "raw";
    if (rendered) { rendered.hidden = isRaw; }
    if (raw) { raw.hidden = !isRaw; }
    btnR.classList.toggle("active", !isRaw);
    btnRaw.classList.toggle("active", isRaw);
    btnR.setAttribute("aria-pressed", String(!isRaw));
    btnRaw.setAttribute("aria-pressed", String(isRaw));
  }

  var dossierRequest = 0;
  function reportUrl(format) {
    return "/api/investigations/" + encodeURIComponent(state.targetId) +
      "/report?format=" + format + "&redact_pii=" + byId("report-redact-pii").checked;
  }

  // Rebuild only report typography. No attributes, links or active elements cross into the page.
  function renderReportHtml(text, container) {
    var parsed = new DOMParser().parseFromString(text, "text/html");
    var allowed = new Set("main section article div span h1 h2 h3 h4 h5 h6 p br hr strong b i em small code pre blockquote ul ol li dl dt dd table thead tbody tfoot tr th td caption".split(" "));
    function copy(source, destination) {
      source.childNodes.forEach(function (node) {
        if (node.nodeType === Node.TEXT_NODE) { destination.append(node.data); }
        if (node.nodeType !== Node.ELEMENT_NODE) { return; }
        if (allowed.has(node.localName)) {
          var element = make(node.localName === "main" ? "div" : node.localName);
          copy(node, element);
          destination.append(element);
        } else if (node.localName === "a") {
          destination.append(node.textContent);
        }
      });
    }
    var body = document.createDocumentFragment();
    copy(parsed.body, body);
    container.replaceChildren(body);
  }

  function previewReport(format, text, source) {
    var rendered = byId("dossier-rendered");
    var binary = format === "pdf" || format === "docx";
    setText("preview-source", source);
    setText("dossier-text", text);
    byId("dossier-mode-raw").disabled = binary;
    byId("dossier-print-btn").disabled = binary || !text;
    if (binary) {
      setDossierMode("rendered");
      rendered.textContent = "Inline preview is unavailable for " + format.toUpperCase() + ". Open the prepared file to inspect it.";
    } else if (format === "html") {
      renderReportHtml(text, rendered);
    } else if (format === "json") {
      rendered.replaceChildren(make("pre", "", text));
    } else {
      renderMarkdownSafe(text, rendered);
    }
  }

  function fetchDossier(format, signal) {
    if (!state.targetId) { return Promise.resolve(); }
    var request = ++dossierRequest;
    format = format || "md";
    if (format === "pdf" || format === "docx") {
      previewReport(format, "", "White-label export requires an EE license.");
      return Promise.resolve(false);
    }
    var url = reportUrl(format);
    var usedTok = getAuthToken();
    byId("dossier-print-btn").disabled = true;
    setText("preview-source", "");
    setText("dossier-text", "");
    setText("dossier-rendered", "Loading report…");
    return fetch(url, {
      headers: authHeaders(), signal: signal
    })
      .catch(function (err) {
        if (isTransientNetworkError(err)) { throw transientError(err); }
        throw err;
      })
      .then(function (response) {
        if (request !== dossierRequest) { return; }
        if (response.status === 401) {
          handleAuthRequired("API authentication required (401 Unauthorized).", usedTok);
          throw new Error("Bearer token required (HTTP 401)");
        }
        return response.text().then(function (text) {
          if (!response.ok) {
            throw new Error(text || ("HTTP " + response.status));
          }
          return text;
        });
      })
      .then(function (text) {
        if (request !== dossierRequest || url !== reportUrl(format) || usedTok !== getAuthToken()) { return; }
        previewReport(format, text, "Live " + format.toUpperCase() + " preview · " +
          (byId("report-redact-pii").checked ? "PII redacted" : "PII redaction off") +
          " · Prepare the package to see the exact output.");
        clearError();
        return true;
      })
      .catch(function (err) {
        if (request !== dossierRequest || url !== reportUrl(format) || usedTok !== getAuthToken()) { return; }
        setText("dossier-rendered", "Report unavailable. Refresh Delivery to retry.");
        if (isTransientNetworkError(err)) { return; }
        showError(err);
      });
  }

  function updateDownloads() {
    ["md", "json", "html"].forEach(function (format) {
      var link = byId("download-" + format);
      if (!link) { return; }
      if (!state.targetId) {
        link.setAttribute("href", "#");
        link.setAttribute("download", "");
        return;
      }
      link.setAttribute("href", reportUrl(format));
      link.setAttribute("download", "dossier-" + state.targetId + "." + format);
    });
  }

  var deliverySeq = 0;
  var deliveryController = null;
  var deliverySnapshot = null;
  var preparedFiles = [];

  function deliveryProfile() {
    var archive = byId("delivery-include-archive").checked;
    var redact = !archive || byId("delivery-archive-redact-pii").checked;
    return {
      report_redact_pii: byId("report-redact-pii").checked,
      include_archive: archive,
      archive_redact_pii: redact,
      keep_stripped_media: archive && redact && byId("delivery-media-policy").value === "stripped"
    };
  }

  function syncDeliverySettings() {
    var archive = byId("delivery-include-archive").checked;
    var redact = byId("delivery-archive-redact-pii");
    var media = byId("delivery-media-policy");
    if (!archive) { redact.checked = true; }
    redact.disabled = !archive;
    media.disabled = !archive || !redact.checked;
    media.querySelector('[value="original"]').disabled = redact.checked;
    media.querySelector('[value="stripped"]').disabled = !archive || !redact.checked;
    media.querySelector('[value="omitted"]').disabled = !redact.checked;
    if (!archive || !redact.checked || media.value === "original") {
      media.value = redact.checked ? "omitted" : "original";
    }
    byId("report-privacy-warning").hidden = byId("report-redact-pii").checked;
    byId("media-policy-note").className = redact.checked ? "muted" : "delivery-warning";
    setText("media-policy-note", !archive ? "Report only. No archive or media included."
      : !redact.checked ? "An unredacted archive includes original media and may expose personal information."
      : media.value === "stripped" ? "The redacted archive includes stripped media."
      : "The redacted archive omits media. Original media requires an unredacted archive.");
    var sign = byId("delivery-sign");
    var draft = byId("delivery-allow-draft");
    sign.disabled = draft.checked;
    draft.disabled = sign.checked;
    setText("delivery-signer-status", sign.checked
      ? "Signing requested. The server checks AI_OSINT_HUB_SIGNING_KEY_PATH during preparation."
      : draft.checked ? "Unsigned draft. No approval required and no receipt issued."
      : "Server signing is off. The package will have no signed receipt.");
    updateDownloads();
  }

  function deliveryBusy(saving) {
    byId("delivery-settings").disabled = saving;
    byId("delivery-signing").disabled = saving;
    byId("delivery-refresh").disabled = saving;
    var status = deliverySnapshot && deliverySnapshot.review_state;
    var canApprove = status === "review_report" || status === "review_changes";
    var ready = status === "ready_to_prepare" && deliverySnapshot.approved !== false;
    var draft = byId("delivery-allow-draft").checked && !byId("delivery-sign").checked;
    byId("delivery-approve").disabled = saving || !canApprove;
    byId("delivery-prepare").disabled = saving || !(ready || (canApprove && draft));
  }

  function clearPackage() {
    preparedFiles = [];
    byId("delivery-package").hidden = true;
    byId("delivery-files").replaceChildren();
    ["package-summary", "package-download-status", "package-limits"].forEach(function (id) { setText(id, ""); });
    clearVerification();
  }

  function stopDelivery() {
    deliverySeq += 1;
    dossierRequest += 1;
    if (deliveryController) { deliveryController.abort(); }
    deliveryController = null;
    deliverySnapshot = null;
    byId("delivery-snapshot").hidden = true;
    byId("delivery-snapshot").replaceChildren();
    clearPackage();
    deliveryBusy(false);
  }

  function clearDelivery(resetSettings) {
    loadingPublicKey = null;
    stopDelivery();
    ["delivery-status", "direct-download-status", "delivery-signer-status", "preview-source",
      "dossier-rendered", "dossier-text"].forEach(function (id) { setText(id, ""); });
    ["verify-files-input", "verify-trusted-pubkey-file", "verify-trusted-pubkey", "verify-roe-pubkey"].forEach(function (id) {
      byId(id).value = "";
    });
    if (resetSettings) {
      byId("delivery-audience").value = "client_redacted";
      byId("delivery-format").value = "md";
      byId("report-redact-pii").checked = true;
      byId("delivery-include-archive").checked = false;
      byId("delivery-sign").checked = false;
      byId("delivery-allow-draft").checked = false;
      syncDeliverySettings();
      setDossierMode("rendered");
    }
  }

  function deliveryNotice(message, error) {
    byId("delivery-status").className = error ? "delivery-error" : "";
    setText("delivery-status", message);
  }

  function displaySnapshot(data) {
    var snap = data.snapshot;
    var profile = deliveryProfile();
    if (!snap || !snap.review_state || !snap.snapshot_fingerprint || data.status === "error" ||
        (data.target_id && data.target_id !== state.targetId) || (snap.target_id && snap.target_id !== state.targetId) ||
        (snap.audience && snap.audience !== byId("delivery-audience").value) ||
        (snap.redaction_profile && Object.keys(profile).some(function (key) {
          return snap.redaction_profile[key] !== profile[key];
        }))) {
      throw new Error("No matching review snapshot was returned. Refresh to retry.");
    }
    var box = byId("delivery-snapshot");
    var line = make("div", "row");
    line.append(reviewBadge(snap));
    if (snap.approved_at) {
      line.append(make("span", "muted", (snap.approved ? "Approved " : "Last approval ") + snap.approved_at));
    }
    var facts = make("dl", "review-facts");
    reviewFact(facts, "Snapshot fingerprint", snap.snapshot_fingerprint, "mono recorded-digest");
    box.replaceChildren(line, facts);
    (snap.excluded_conflicts || []).forEach(function (conflict) {
      var row = make("p");
      row.append(make("span", "review-badge", "Excluded"), " ", make("span", "mono", conflict.contradiction_id),
        " · ", conflict.reason);
      box.append(row);
    });
    var warnings = make("div", "delivery-warning");
    appendDetails(warnings, "Changes since approval", snap.stale_reasons);
    appendDetails(warnings, "Integrity issues", snap.integrity_issues);
    appendDetails(warnings, "Limitations", snap.limitations);
    if (snap.review_state === "needs_review") {
      warnings.append(make("p", "", "Resolve or exclude open disagreements in Review before approval."));
    }
    if (warnings.childElementCount) { box.append(warnings); }
    box.hidden = false;
    deliverySnapshot = snap;
  }

  function deliveryPath(endpoint) {
    return "/api/investigations/" + encodeURIComponent(state.targetId) + endpoint;
  }

  async function refreshDelivery(conflict) {
    stopDelivery();
    if (!state.targetId || state.authLocked) { return false; }
    syncDeliverySettings();
    var seq = deliverySeq;
    deliveryController = new AbortController();
    var signal = deliveryController.signal;
    var query = new URLSearchParams({ audience: byId("delivery-audience").value, ...deliveryProfile() });
    var preview = fetchDossier(byId("delivery-format").value, signal);
    deliveryNotice(conflict || "Checking selection…", !!conflict);
    try {
      var data = await api(deliveryPath("/review") + "?" + query, { signal: signal });
      if (seq !== deliverySeq) { return false; }
      if (data.snapshot) { displaySnapshot(data); }
      deliveryNotice(conflict || "", !!conflict);
      deliveryBusy(false);
    } catch (err) {
      if (seq !== deliverySeq) { return false; }
      deliveryNotice((conflict ? conflict + " " : "") + "Review unavailable. " + err.message, true);
    }
    return preview;
  }

  function postDelivery(path, body, signal) {
    return api(path, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body), signal: signal
    });
  }

  async function submitDelivery(prepare) {
    if (!deliverySnapshot || state.authLocked || byId(prepare ? "delivery-prepare" : "delivery-approve").disabled) { return; }
    if (prepare && byId("delivery-allow-draft").checked && byId("delivery-sign").checked) {
      deliveryNotice("Draft deliveries cannot be signed.");
      return;
    }
    var seq = ++deliverySeq;
    var profile = deliveryProfile();
    var body = {
      expected_snapshot_fingerprint: deliverySnapshot.snapshot_fingerprint,
      expected_revision: deliverySnapshot.decisions_revision,
      audience: byId("delivery-audience").value
    };
    if (prepare) {
      Object.assign(body, profile, {
        fmt: byId("delivery-format").value,
        allow_draft: byId("delivery-allow-draft").checked,
        sign: byId("delivery-sign").checked
      });
    } else {
      body.redaction_profile = profile;
    }
    deliveryBusy(true);
    deliveryNotice(prepare ? "Preparing files…" : "Recording approval…");
    try {
      var result = await postDelivery(deliveryPath(prepare ? "/delivery/prepare" : "/review/approve"),
        body, deliveryController.signal);
      if (seq !== deliverySeq) { return; }
      if (result.snapshot && result.snapshot.snapshot_fingerprint !== body.expected_snapshot_fingerprint) {
        return refreshDelivery("Review changes. The snapshot changed. Review the new selection and approve again.");
      }
      if (prepare) {
        var files = await readPreparedFiles(result, body);
        if (seq !== deliverySeq) { return; }
        if (result.snapshot) { displaySnapshot(result); }
        showPreparedFiles(result, files, body.fmt);
        if (body.sign && !result.receipt_issued) {
          deliveryNotice("Signing was requested but no receipt was issued. These files are unsigned.", true);
        } else {
          deliveryNotice("Package prepared. Download each file below.");
        }
      } else {
        displaySnapshot(result);
        deliveryNotice(deliverySnapshot.approved ? "Current selection approved." : "Check the updated review state.");
        refreshCases();
      }
    } catch (err) {
      if (seq !== deliverySeq) { return; }
      if (err.status === 409) {
        return refreshDelivery("Review changes (409). " + err.message +
          " Review the latest selection, address open disagreements and approve again.");
      }
      var prefix = err.status === 402 ? "License required (402). " : err.status === 501 ? "EE unavailable (501). "
        : prepare ? "Preparation failed. " : "Approval failed. ";
      deliveryNotice(prefix + err.message, true);
    } finally {
      if (seq === deliverySeq) { deliveryBusy(false); }
    }
  }

  async function packageFile(role, filename, bytes, type, expectedHash) {
    if (!filename) { throw new Error("A prepared file has no name."); }
    var digest = expectedHash;
    if (window.crypto.subtle) {
      var hash = await window.crypto.subtle.digest("SHA-256", bytes);
      digest = Array.from(new Uint8Array(hash), function (b) { return b.toString(16).padStart(2, "0"); }).join("");
      if (expectedHash && digest !== expectedHash) { throw new Error("SHA-256 mismatch for " + filename); }
    }
    return { role: role, filename: filename, bytes: bytes, type: type, sha256: digest };
  }

  async function readPreparedFiles(result, selection) {
    if (!Array.isArray(result.files) || !result.files.some(function (item) { return item.role === "report"; })) {
      throw new Error("No prepared report was returned.");
    }
    var files = [];
    for (var item of result.files) {
      if (item.role === "report" && item.format !== selection.fmt) { throw new Error("Unexpected report format."); }
      var raw = window.atob(item.data_base64);
      if (raw.length !== item.bytes) { throw new Error("Incomplete file " + item.filename); }
      var bytes = new Uint8Array(raw.length);
      for (var i = 0; i < raw.length; i += 1) { bytes[i] = raw.charCodeAt(i); }
      files.push(await packageFile(item.role, item.filename, bytes, item.media_type, item.sha256));
    }
    if (selection.include_archive !== files.some(function (file) { return file.role === "archive"; })) {
      throw new Error("The archive does not match the current selection.");
    }
    if (result.receipt_issued) {
      if (!result.receipt_json || !result.signature_b64) { throw new Error("Incomplete receipt or detached signature."); }
      // Match the server's detached pair byte for byte, including the signature's final LF.
      var encoder = new TextEncoder();
      files.push(await packageFile("receipt", result.receipt_filename, encoder.encode(result.receipt_json), "application/json"));
      files.push(await packageFile("signature", result.signature_filename, encoder.encode(result.signature_b64 + "\n"), "text/plain"));
    }
    return files;
  }

  function showPreparedFiles(result, files, format) {
    var report = files.find(function (file) { return file.role === "report"; });
    var text = format === "pdf" || format === "docx" ? "" :
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(report.bytes);
    dossierRequest += 1;
    previewReport(format, text, "Prepared file · " + report.filename + " · " + report.bytes.length + " bytes");
    preparedFiles = files;
    clearVerification();
    var signer = result.receipt_issued
      ? "Signed package · " + result.signer_key_id + " · " + result.trust_status
      : (result.draft ? "Unsigned draft" : "Unsigned package · Approved") + " · No receipt issued";
    setText("delivery-signer-status", signer);
    setText("package-summary", signer + " · " + result.delivery_id);
    setText("package-limits", result.limitation_statement);
    setText("package-download-status", "");
    var list = byId("delivery-files");
    list.replaceChildren();
    files.forEach(function (file) {
      var row = make("li");
      var info = make("div");
      info.append(make("strong", "", file.filename), " · " + file.role + " · " + file.bytes.length + " bytes",
        make("span", "mono", "SHA-256 " + (file.sha256 || "unavailable in this browser context")));
      var button = make("button", "secondary", "Download " + file.role);
      button.type = "button";
      button.addEventListener("click", function () {
        if (files !== preparedFiles || state.authLocked) { return; }
        try {
          startDownload(new Blob([file.bytes], { type: file.type }), file.filename, "package-download-status");
        } catch (err) {
          setText("package-download-status", "Download interrupted. " + err.message + " Retry the download.");
        }
      });
      row.append(info, button);
      list.append(row);
    });
    byId("delivery-package").hidden = false;
    byId("package-heading").focus();
  }

  var verifyController = null;
  var loadingPublicKey = null;

  function verifyBusy(busy) {
    busy = busy || !!loadingPublicKey;
    byId("verify-package").disabled = busy;
    byId("verify-last").disabled = busy || !preparedFiles.length;
  }

  function clearVerification() {
    if (verifyController) { verifyController.abort(); }
    verifyController = null;
    byId("verify-results").hidden = true;
    byId("verify-results").replaceChildren();
    setText("verify-status", "");
    verifyBusy(false);
  }

  function verificationBadge(status) {
    var tone = status === "valid_trusted" ? "ready" : status === "not_included" ? ""
      : ["signer_unconfirmed", "unsigned", "unreceipted"].includes(status) ? "review" : "check_case";
    return make("span", "review-badge " + tone, status);
  }

  function matchLabel(value) {
    return value == null ? "Not checked" : value ? "Yes" : "No";
  }

  function verificationCard(role, result) {
    var card = make("section");
    card.id = "verify-" + role + "-result";
    card.append(make("h3", "", role === "archive" ? "Archive verification" : "Report verification"),
      verificationBadge(result.status));
    if (result.filename) { card.append(make("p", "mono", result.filename)); }
    var facts = make("dl", "review-facts");
    reviewFact(facts, "Byte count matches", matchLabel(result.bytes_match));
    reviewFact(facts, "SHA-256 matches", matchLabel(result.sha256_match));
    var bundle = result.bundle_verification;
    if (bundle) {
      reviewFact(facts, "Bundle verification", bundle.trust_status || bundle.status);
      reviewFact(facts, "Bundle valid", matchLabel(bundle.valid));
      reviewFact(facts, "Audit events", bundle.chain_event_count);
      reviewFact(facts, "Authorization document present", matchLabel(bundle.roe_present));
    }
    card.append(facts);
    if (result.status === "unreceipted") {
      card.append(make("p", "delivery-warning", "This report has no receipt coverage. Archive trust never transfers to a separate report."));
    }
    appendDetails(card, "Errors", result.errors);
    appendDetails(card, "Warnings", result.warnings);
    return card;
  }

  function displayVerification(report, source) {
    if (!report.overall_status || !report.report_result || !report.archive_result) {
      throw new Error("The server returned an incomplete verification result.");
    }
    var box = byId("verify-results");
    var line = make("div", "row");
    var badge = verificationBadge(report.overall_status);
    badge.id = "verify-overall-status";
    line.append(make("h3", "", "Overall status"), badge);
    var explanation = {
      valid_trusted: "The supplied trust reference confirms the signer and the listed files match.",
      signer_unconfirmed: "The signer is unconfirmed. Check the public key with the sender through an independent channel.",
      invalid_signature: "The signature check failed. Check the receipt, signature and trusted public key.",
      missing_file: "The receipt lists files that were not supplied.",
      changed_file: "One or more files differ from the bytes covered by the receipt.",
      missing_receipt: "No receipt was found. A separate report has no receipt coverage.",
      unexpected_extra_file: "Files outside the receipt were supplied. Review the extra files before sharing.",
      unsupported_version: "This verifier does not support the supplied receipt version.",
      invalid: "The package failed verification. Check the errors below."
    };
    box.replaceChildren(line, make("p", "", explanation[report.overall_status]), make("p", "muted", source));
    var facts = make("dl", "review-facts");
    reviewFact(facts, "Receipt signature", report.signature_status);
    if (report.signer_key_id) { reviewFact(facts, "Signer", report.signer_key_id, "mono"); }
    if (report.conditions && report.conditions.length > 1) { reviewFact(facts, "Conditions", report.conditions.join(", ")); }
    var cards = make("div", "verify-cards");
    cards.append(verificationCard("report", report.report_result), verificationCard("archive", report.archive_result));
    box.append(facts, cards);
    var changes = make("dl", "review-facts");
    reviewFact(changes, "Missing files", (report.missing_files || []).join(", ") || "None", "mono");
    reviewFact(changes, "Changed files", (report.changed_files || []).join(", ") || "None", "mono");
    reviewFact(changes, "Extra files", (report.extra_files || []).join(", ") || "None", "mono");
    box.append(changes);
    appendDetails(box, "Errors", report.errors);
    appendDetails(box, "Warnings", report.warnings);
    var notices = new Set(report.notices || []);
    if (report.audit_events_supplied === false) { notices.add("No audit events supplied"); }
    if (report.authorization_document_supplied === false) { notices.add("Authorization document absent"); }
    if (report.original_evidence_unavailable) { notices.add("Original unredacted evidence is unavailable in this delivery package."); }
    var limits = make("div", "verify-notices");
    appendDetails(limits, "Evidence limits", Array.from(notices));
    limits.append(make("p", "", report.limitation_statement ||
      "A receipt covers signer identity under the supplied trust reference and exact bytes only."));
    limits.append(make("p", "", "Edited files, including HTML and DOCX, lose receipt coverage and require fresh approval and attestation."));
    box.append(limits);
    box.hidden = false;
    box.focus({ preventScroll: true });
    box.scrollIntoView({ block: "start" });
  }

  async function verifyPackage(last) {
    clearVerification();
    verifyController = new AbortController();
    var signal = verifyController.signal;
    verifyBusy(true);
    setText("verify-status", "Checking exact files…");
    try {
      var inputs = last ? preparedFiles : Array.from(byId("verify-files-input").files);
      if (!inputs.length) { throw new Error("Select the files to verify."); }
      if (inputs.reduce(function (n, file) { return n + (last ? file.bytes.length : file.size); }, 0) > 50 * 1024 * 1024) {
        throw new Error("The package exceeds the 50 MiB upload limit.");
      }
      var signer = byId("verify-trusted-pubkey").value.trim();
      var roe = byId("verify-roe-pubkey").value.trim();
      if (/PRIVATE KEY/.test(signer + roe)) { throw new Error("Only public keys are accepted."); }
      var body = { files: [] };
      if (signer) { body.trusted_pubkey = signer; }
      if (roe) { body.roe_trusted_pubkeys = roe; }
      for (var file of inputs) {
        var bytes = last ? file.bytes.buffer : await file.arrayBuffer();
        if (signal.aborted) { return; }
        body.files.push({ filename: last ? file.filename : file.name, data_base64: arrayBufferToBase64(bytes) });
      }
      var report = await postDelivery("/api/delivery/verify", body, signal);
      if (signal.aborted) { return; }
      displayVerification(report, last ? "Checked the prepared files in memory. Saved copies must be checked separately."
        : "Checked the files selected on this device.");
      setText("verify-status", "");
    } catch (err) {
      if (!signal.aborted) { setText("verify-status", "Verification unavailable. " + err.message); }
    } finally {
      if (!signal.aborted) { verifyBusy(false); }
    }
  }

  function printDossier() {
      if (!state.targetId || state.authLocked) { return; }
    if (!byId("workspace-view").hidden && byId("tab-dossier").classList.contains("active")) {
      if (!byId("dossier-print-btn").disabled) { window.print(); }
      return;
    }
    activateTab("dossier").then(function (ready) { if (ready) { window.print(); } });
  }

  function wireDelivery() {
    ["delivery-settings", "delivery-signing"].forEach(function (id) {
      byId(id).addEventListener("change", function () { refreshDelivery(); });
    });
    byId("delivery-refresh").addEventListener("click", function () { refreshDelivery(); });
    byId("delivery-approve").addEventListener("click", function () { submitDelivery(false); });
    byId("delivery-prepare").addEventListener("click", function () { submitDelivery(true); });
    byId("dossier-print-btn").addEventListener("click", printDossier);
    ["preview", "verify"].forEach(function (target) {
      byId("jump-" + target).addEventListener("click", function () {
        var heading = byId(target + "-heading");
        heading.focus({ preventScroll: true });
        heading.scrollIntoView({ block: "start" });
      });
    });
    byId("verify-package").addEventListener("click", function () { verifyPackage(false); });
    byId("verify-last").addEventListener("click", function () { verifyPackage(true); });
    byId("verify-files-input").addEventListener("change", clearVerification);
    byId("verify-roe-pubkey").addEventListener("input", clearVerification);
    byId("verify-trusted-pubkey").addEventListener("input", function () {
      byId("verify-trusted-pubkey-file").value = "";
      clearVerification();
    });
    byId("verify-trusted-pubkey-file").addEventListener("change", async function (event) {
      clearVerification();
      var input = event.target;
      var file = input.files[0];
      if (!file) { return; }
      loadingPublicKey = file;
      byId("verify-trusted-pubkey").value = "";
      verifyBusy(true);
      try {
        var text = await file.text();
        if (file !== input.files[0]) { return; }
        if (/PRIVATE KEY/.test(text)) { throw new Error("Use a public key file."); }
        byId("verify-trusted-pubkey").value = text.trim();
      } catch (err) {
        if (file === input.files[0]) { setText("verify-status", "Cannot load key. " + err.message); }
      } finally {
        if (loadingPublicKey === file) {
          loadingPublicKey = null;
          verifyBusy(false);
        }
      }
    });
  }

  function runSpecificPivot(pivotId) {
    if (!state.targetId) { showError(new Error("start an investigation first")); return; }
    clearError();
    setStatus("stepping");
    api("/api/investigations/" + encodeURIComponent(state.targetId) + "/step", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(pivotId ? { pivot_id: pivotId } : {})
    }).then(function (data) {
      setStatus(data && data.status ? String(data.status) : "stepped");
      return refreshState();
    }).catch(function (err) { setStatus("error"); showError(err); });
  }

  function runNextPivot() {
    runSpecificPivot(null);
  }

  function runBatchPivots() {
    if (!state.targetId) { showError(new Error("start an investigation first")); return; }
    clearError();
    setStatus("stepping batch");
    api("/api/investigations/" + encodeURIComponent(state.targetId) + "/step-batch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ max_pivots: 3 })
    }).then(function (data) {
      setStatus(data && data.status ? String(data.status) : "stepped");
      return refreshState();
    }).catch(function (err) { setStatus("error"); showError(err); });
  }

  function pivotSelectedEntity() {
    if (!state.selectedNode || !state.payload) { return; }
    var pivots = state.payload.pivots || [];
    var match = null;
    for (var i = 0; i < pivots.length; i += 1) {
      if (pivots[i].entity_id === state.selectedNode.id) { match = pivots[i]; break; }
    }
    runSpecificPivot(match ? match.pivot_id : null);
  }

  function renderCredentialStatuses(payload) {
    var providers = (payload && payload.providers) || {};
    Object.keys(providers).forEach(function (provider) {
      var badge = byId("cred-status-" + provider);
      if (!badge) { return; }
      var info = providers[provider] || {};
      var status = String(info.auth_status || "");
      var configured = !!info.configured;
      badge.textContent = (configured ? "Configured" : "Not Set") +
        (status ? " · " + status : "");
      badge.className = "cred-badge " + (configured ? "ok"
        : (status === "KEYLESS_LIMITED" ? "info" : "miss"));
    });
    var summary = (payload && payload.summary) || {};
    setText("api-keys-message", "Configured " + (summary.configured || 0) + "/" +
      (summary.total || 0) + " providers. Keys are masked and stored locally.");
  }

  function openApiKeys() {
    var modal = byId("api-keys-modal");
    if (!modal) { return; }
    modal.hidden = false;
    setText("api-keys-message", "Loading credential status…");
    api("/api/credentials")
      .then(renderCredentialStatuses)
      .catch(function (err) { setText("api-keys-message", String(err.message || err)); });
    var first = byId("key-github");
    if (first) { try { first.focus(); } catch (err) { /* ignore */ } }
  }

  function closeApiKeys() {
    var modal = byId("api-keys-modal");
    if (modal) { modal.hidden = true; }
  }

  function saveApiKeys() {
    var values = {
      github_token: byId("key-github") ? byId("key-github").value.trim() : "",
      virustotal_api_key: byId("key-virustotal") ? byId("key-virustotal").value.trim() : "",
      shodan_api_key: byId("key-shodan") ? byId("key-shodan").value.trim() : "",
      censys_api_id: byId("key-censys-id") ? byId("key-censys-id").value.trim() : "",
      censys_api_secret: byId("key-censys-secret") ? byId("key-censys-secret").value.trim() : "",
      hunter_api_key: byId("key-hunter") ? byId("key-hunter").value.trim() : "",
      serpapi_api_key: byId("key-serpapi") ? byId("key-serpapi").value.trim() : "",
      tineye_api_key: byId("key-tineye") ? byId("key-tineye").value.trim() : ""
    };
    var body = {};
    Object.keys(values).forEach(function (key) {
      if (values[key]) { body[key] = values[key]; }
    });
    if (!Object.keys(body).length) {
      setText("api-keys-message", "Enter at least one API key to save.");
      return;
    }
    setText("api-keys-message", "Saving and syncing…");
    api("/api/credentials", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (payload) {
      renderCredentialStatuses(payload);
      setText("api-keys-message", "Saved " + ((payload.saved || []).join(", ") || "keys") +
        "; TheHarvester config synced and tool auth statuses refreshed.");
      ["key-github", "key-virustotal", "key-shodan", "key-censys-id",
       "key-censys-secret", "key-hunter", "key-serpapi", "key-tineye"].forEach(function (id) {
        var input = byId(id);
        if (input) { input.value = ""; }
      });
      refreshToolsHealth();
    }).catch(function (err) {
      setText("api-keys-message", String(err.message || err));
    });
  }

  function deleteApiCredential(provider) {
    setText("api-keys-message", "Deleting " + provider + "…");
    api("/api/credentials/" + encodeURIComponent(provider), { method: "DELETE" })
      .then(function (payload) {
        renderCredentialStatuses(payload);
        setText("api-keys-message", "Deleted credential for " + provider + ".");
        refreshToolsHealth();
      }).catch(function (err) { setText("api-keys-message", String(err.message || err)); });
  }

  function testApiCredential(provider) {
    setText("api-keys-message", "Testing " + provider + "…");
    api("/api/credentials/" + encodeURIComponent(provider) + "/test", { method: "POST" })
      .then(function (payload) {
        setText("api-keys-message", provider + ": " + String(payload.detail || payload.status || "checked"));
      }).catch(function (err) { setText("api-keys-message", String(err.message || err)); });
  }

  var CHECKLIST_KEY = "ai_osint_quickstart_v2";
  var THEME_KEY = "ai_osint_hub_theme";
  var THEMES = ["clean-light", "warm-paper", "midnight-slate", "gruvbox-dark", "system"];
  var darkPreference = window.matchMedia("(prefers-color-scheme: dark)");
  var resizeTimer = null;
  var cmdSelectedIdx = 0;
  var cmdFiltered = [];
  var activeMcpClient = "antigravity";

  function loadChecklistState() {
    try {
      var raw = window.localStorage ? window.localStorage.getItem(CHECKLIST_KEY) : null;
      return raw ? JSON.parse(raw) : { dismissed: false, steps: {} };
    } catch (err) {
      return { dismissed: false, steps: {} };
    }
  }

  function saveChecklistState(data) {
    try {
      if (window.localStorage) {
        window.localStorage.setItem(CHECKLIST_KEY, JSON.stringify(data));
      }
    } catch (err) { /* ignore storage restrictions */ }
  }

  function applyChecklistUI() {
    var box = byId("quickstart-checklist");
    if (!box) { return; }
    var st = loadChecklistState();
    box.hidden = !!st.dismissed;
    var items = box.querySelectorAll(".checklist-item");
    for (var i = 0; i < items.length; i += 1) {
      var stepId = items[i].getAttribute("data-step");
      var done = !!(st.steps && st.steps[stepId]);
      items[i].classList.toggle("done", done);
      var mark = items[i].firstElementChild;
      if (mark) { mark.textContent = done ? "[x]" : "[ ]"; }
    }
  }

  function markChecklistStep(stepNum) {
    var st = loadChecklistState();
    if (!st.steps) { st.steps = {}; }
    st.steps[String(stepNum)] = true;
    saveChecklistState(st);
    applyChecklistUI();
  }

  function dismissChecklist() {
    var st = loadChecklistState();
    st.dismissed = true;
    saveChecklistState(st);
    applyChecklistUI();
  }

  var lastViewportBand = null;

  function viewportBandForWidth(w) {
    if (w <= 960) { return "narrow"; }
    if (w <= 1220) { return "medium"; }
    return "wide";
  }

  function syncRailButtons() {
    var classes = byId("workbench").classList;
    byId("toggle-left-rail").setAttribute("aria-expanded", String(!classes.contains("rail-left-collapsed")));
    byId("toggle-right-rail").setAttribute("aria-expanded", String(!classes.contains("rail-right-collapsed")));
  }

  function syncResponsiveRails(force) {
    var wb = byId("workbench");
    if (!wb) { return; }
    var band = viewportBandForWidth(window.innerWidth || 1280);
    if (!force && band === lastViewportBand) { return; }
    lastViewportBand = band;
    if (wb.classList.contains("in-review") || wb.classList.contains("in-delivery") || band === "narrow") {
      wb.classList.add("rail-left-collapsed");
      wb.classList.add("rail-right-collapsed");
    } else if (band === "medium") {
      wb.classList.remove("rail-left-collapsed");
      wb.classList.add("rail-right-collapsed");
    } else {
      wb.classList.remove("rail-left-collapsed");
      wb.classList.remove("rail-right-collapsed");
    }
    syncRailButtons();
    scheduleCyResize();
  }

  function scheduleCyResize() {
    if (resizeTimer) { window.clearTimeout(resizeTimer); }
    resizeTimer = window.setTimeout(function () {
      if (state.cy) {
        state.cy.resize();
        state.cy.fit(undefined, 40);
      }
    }, 150);
  }

  function applyTheme(name) {
    var chosen = THEMES.indexOf(name) !== -1 ? name : "clean-light";
    var active = chosen === "system" ? (darkPreference.matches ? "midnight-slate" : "clean-light") : chosen;
    document.documentElement.setAttribute("data-theme", active);
    var sel = byId("theme-select");
    if (sel) { sel.value = chosen; }
    try {
      if (window.localStorage) {
        window.localStorage.setItem(THEME_KEY, chosen);
      }
    } catch (err) { /* ignore */ }
    if (state.cy) {
      try { state.cy.style(cytoscapeStyles()); } catch (err) { /* ignore */ }
    }
  }

  function cycleThemeMode() {
    var cur = byId("theme-select").value;
    var idx = THEMES.indexOf(cur);
    applyTheme(THEMES[(idx + 1) % THEMES.length]);
  }

  function restoreThemeMode() {
    try {
      var saved = window.localStorage ? window.localStorage.getItem(THEME_KEY) : null;
      applyTheme(saved || "clean-light");
    } catch (err) {
      applyTheme("clean-light");
    }
  }

  function loadDemoCase() {
    var request = reviewRequestSeq;
    clearError();
    setStatus("seeding demo");
    return api("/api/demo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ overwrite: false })
    }).then(function (data) {
      if (request !== reviewRequestSeq || state.authLocked) { return; }
      if (!data || !data.target_id) { throw new Error("demo returned no target_id"); }
      var pending = openCaseFromInbox(data.target_id, data.review_state);
      setStatus("COMPLETED", true);
      markChecklistStep(1);
      return Promise.all([refreshCases(), pending]);
    }).catch(function (err) {
      if (request !== reviewRequestSeq || state.authLocked) { return; }
      setStatus("error");
      showError(err);
    });
  }

  function exportCaseBundle() {
    if (!state.targetId) {
      showError(new Error("select or load an investigation first"));
      return;
    }
    var redactEl = byId("export-redact-pii");
    var redact = !!(redactEl && redactEl.checked);
    var keepMediaEl = byId("export-keep-stripped-media");
    var keepMedia = redact && !!(keepMediaEl && keepMediaEl.checked);
    var privacy = redact
      ? "PII redaction enabled. " + (keepMedia ? "Stripped media included." : "Media omitted.")
      : "PII redaction off. Original media may be included.";
    if (!window.confirm("Download unsigned .osintcase.zip?\n" + privacy +
        "\nReport settings are separate. Change archive options under Bundles & Case Diff.")) { return; }
    var url = "/api/investigations/" + encodeURIComponent(state.targetId) +
      "/bundle?redact_pii=" + (redact ? "true" : "false") +
      "&keep_stripped_media=" + (keepMedia ? "true" : "false");
    return downloadAuthenticated(url, state.targetId + ".osintcase.zip");
  }

  function arrayBufferToBase64(buffer) {
    var bytes = new Uint8Array(buffer);
    var chunks = [];
    var step = 0x8000;
    for (var i = 0; i < bytes.length; i += step) {
      chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + step)));
    }
    return window.btoa(chunks.join(""));
  }

  function importCaseBundleFile(file) {
    if (!file) { return; }
    clearError();
    setStatus("importing bundle");
    var reader = new FileReader();
    reader.onload = function () {
      var b64 = arrayBufferToBase64(reader.result);
      var overwriteEl = byId("import-overwrite-bundle");
      var overwrite = !!(overwriteEl && overwriteEl.checked);
      api("/api/bundles/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: file.name || "case.osintcase.zip",
          data_base64: b64,
          overwrite: overwrite
        })
      }).then(function (data) {
        var tid = (data && (data.target_id || (data.manifest && data.manifest.target_id))) || null;
        if (!tid) { throw new Error("imported bundle did not return target_id"); }
        var pending = selectCaseById(tid);
        setStatus("COMPLETED", true);
        markChecklistStep(1);
        return Promise.all([refreshCases(), pending]);
      }).catch(function (err) {
        setStatus("error");
        showError(err);
      });
    };
    reader.onerror = function () {
      setStatus("error");
      showError(new Error("failed to read selected bundle file"));
    };
    reader.readAsArrayBuffer(file);
  }

  var PRESET_HINTS = {
    person: {
      hint: "Preset: Person / Handle — provide a name, handle, or email to trace cross-platform identity.",
      focus: "in-name"
    },
    domain: {
      hint: "Preset: Domain / Org — enter a target domain, organization, or IP for passive DNS, RDAP, CT & ASN mapping.",
      focus: "in-domains"
    },
    media: {
      hint: "Preset: Image / Media — paste an image URL or start a case to run perceptual-hash & EXIF forensics.",
      focus: "in-urls"
    },
    custom: {
      hint: "Preset: Custom Clue — paste free-form OSINT notes, handles, phones, or mixed selectors.",
      focus: "in-raw"
    }
  };

  function setIntakePreset(presetKey) {
    var key = PRESET_HINTS[presetKey] ? presetKey : "person";
    var bar = byId("intake-presets");
    if (bar) {
      var btns = bar.querySelectorAll(".preset-pill");
      for (var i = 0; i < btns.length; i += 1) {
        btns[i].classList.toggle("active", btns[i].getAttribute("data-preset") === key);
      }
    }
    setText("intake-preset-hint", PRESET_HINTS[key].hint);
    var focusEl = byId(PRESET_HINTS[key].focus);
    if (focusEl) { try { focusEl.focus(); } catch (err) { /* ignore */ } }
  }

  function openScopeAuthModal() {
    var modal = byId("scope-auth-modal");
    if (modal) { modal.hidden = false; }
    var confirmBtn = byId("confirm-scope-auth");
    if (confirmBtn) { try { confirmBtn.focus(); } catch (err) { /* ignore */ } }
  }

  function closeScopeAuthModal(confirmed) {
    var modal = byId("scope-auth-modal");
    if (modal) { modal.hidden = true; }
    var activeBox = byId("in-active");
    if (activeBox) { activeBox.checked = !!confirmed; }
  }

  function fetchMcpConfig(client) {
    activeMcpClient = client || activeMcpClient || "antigravity";
    var tabs = byId("mcp-client-tabs");
    if (tabs) {
      var pills = tabs.querySelectorAll(".preset-pill");
      for (var i = 0; i < pills.length; i += 1) {
        pills[i].classList.toggle("active", pills[i].getAttribute("data-mcp-client") === activeMcpClient);
      }
    }
    setText("mcp-copy-status", "");
    setText("mcp-config-pre", "Loading MCP snippet…");
    return api("/api/mcp-config?client=" + encodeURIComponent(activeMcpClient)).then(function (data) {
      setText("mcp-config-path", data.config_path_hint || data.path || "—");
      var jsonText = data.snippet_json || data.config_json || JSON.stringify(data.snippet || data.config || data, null, 2);
      setText("mcp-config-pre", jsonText);
    }).catch(function (err) {
      setText("mcp-config-pre", "Error: " + String(err.message || err));
    });
  }

  function openMcpSetup() {
    var modal = byId("mcp-setup-modal");
    if (!modal) { return; }
    modal.hidden = false;
    fetchMcpConfig(activeMcpClient);
  }

  function closeMcpSetup() {
    var modal = byId("mcp-setup-modal");
    if (modal) { modal.hidden = true; }
  }

  function buildCommandItems() {
    var items = [
      { label: "New Investigation…", category: "Action", run: function () { openNewInvestigationModal(); } },
      { label: "Load Interactive Demo Case (Aurora Meridian)", category: "Action", run: function () { loadDemoCase(); } },
      { label: "Run Next Pivot", category: "Pivot", run: function () { runNextPivot(); } },
      { label: "Step Batch (3x Pivots)", category: "Pivot", run: function () { runBatchPivots(); } },
      { label: "Export unsigned archive (.osintcase.zip)", category: "Bundle", run: exportCaseBundle },
      { label: "Import Case Bundle (.osintcase.zip)", category: "Bundle", run: function () { var f = byId("bundle-file-input"); if (f) { f.click(); } } },
      { label: "Open Tools & Policy Matrix", category: "Tools", run: function () { openToolsModal(""); } },
      { label: "Open API Keys Vault", category: "Settings", run: function () { openApiKeys(); } },
      { label: "Open 10-Second MCP Setup", category: "MCP", run: function () { openMcpSetup(); } },
      { label: "Cycle Color Theme", category: "View", run: function () { cycleThemeMode(); } },
      { label: "Print / Save Dossier PDF", category: "Dossier", run: printDossier },
      { label: "Switch Tab: Disagreement Review", category: "Tab", run: function () { activateTab("review"); } },
      { label: "Switch Tab: Overview", category: "Tab", run: function () { activateTab("overview"); } },
      { label: "Switch Tab: Visuals & Photos", category: "Tab", run: function () { activateTab("visuals"); } },
      { label: "Switch Tab: Graph", category: "Tab", run: function () { activateTab("graph"); } },
      { label: "Switch Tab: Timeline", category: "Tab", run: function () { activateTab("timeline"); } },
      { label: "Switch Tab: Dossier", category: "Tab", run: function () { activateTab("dossier"); } },
      { label: "Switch Tab: Logs & Telemetry", category: "Tab", run: function () { activateTab("telemetry"); } }
    ];
    var nodes = (state.payload && state.payload.graph && state.payload.graph.nodes) || [];
    nodes.slice(0, 60).forEach(function (node) {
      items.push({
        label: "Jump to " + String(node.type) + ": " + String(node.value),
        category: String(node.status || "Entity"),
        run: function () {
          activateTab("graph");
          inspectEntity(node, state.payload);
          if (state.cy) {
            var el = state.cy.getElementById(node.id);
            if (el && el.length) {
              if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) { state.cy.center(el); }
              else { state.cy.animate({ center: { eles: el } }, { duration: 150 }); }
            }
          }
        }
      });
    });
    return items;
  }

  function renderCommandPaletteResults() {
    var list = byId("cmd-palette-results");
    var input = byId("cmd-palette-input");
    if (!list) { return; }
    var q = input ? String(input.value || "").trim().toLowerCase() : "";
    var all = buildCommandItems();
    cmdFiltered = all.filter(function (item) {
      return !q || item.label.toLowerCase().indexOf(q) !== -1 || item.category.toLowerCase().indexOf(q) !== -1;
    }).slice(0, 18);
    if (cmdSelectedIdx >= cmdFiltered.length) { cmdSelectedIdx = Math.max(0, cmdFiltered.length - 1); }
    list.textContent = "";
    if (!cmdFiltered.length) {
      list.appendChild(make("li", "cmd-item muted", "No matching commands or entities."));
      return;
    }
    cmdFiltered.forEach(function (item, idx) {
      var li = make("li", "cmd-item" + (idx === cmdSelectedIdx ? " selected" : ""));
      li.setAttribute("role", "option");
      li.appendChild(make("span", "", item.label));
      li.appendChild(make("span", "badge", item.category));
      li.addEventListener("click", function () {
        closeCommandPalette();
        markChecklistStep(3);
        item.run();
      });
      list.appendChild(li);
    });
  }

  function openCommandPalette() {
    var modal = byId("cmd-palette-modal");
    if (!modal) { return; }
    modal.hidden = false;
    cmdSelectedIdx = 0;
    var input = byId("cmd-palette-input");
    if (input) { input.value = ""; }
    renderCommandPaletteResults();
    if (input) { try { input.focus(); } catch (err) { /* ignore */ } }
  }

  function closeCommandPalette() {
    var modal = byId("cmd-palette-modal");
    if (modal) { modal.hidden = true; }
  }

  function setActiveTab(name) {
    var evidence = name !== "review" && name !== "dossier";
    byId("evidence-tabs").hidden = !evidence;
    byId("nav-evidence").classList.toggle("active", evidence);
    byId("nav-evidence").setAttribute("aria-pressed", String(evidence));
    var tabs = document.querySelectorAll(".tab");
    for (var index = 0; index < tabs.length; index += 1) {
      var active = tabs[index].getAttribute("data-tab") === name;
      tabs[index].classList.toggle("active", active);
      tabs[index].setAttribute("aria-pressed", String(active));
    }
    var panels = document.querySelectorAll(".tab-panel");
    for (var panelIndex = 0; panelIndex < panels.length; panelIndex += 1) {
      panels[panelIndex].classList.toggle("active",
        panels[panelIndex].id === "tab-" + name);
    }
  }

  function activateTab(name, conflictId) {
    var wb = byId("workbench");
    var leavingReview = wb.classList.contains("in-review") && name !== "review";
    var leavingDelivery = wb.classList.contains("in-delivery") && name !== "dossier";
    if (leavingDelivery) { clearDelivery(false); }
    if (leavingReview) {
      clearReview();
      clearInspector();
    }
    showWorkspace();
    setActiveTab(name);
    wb.classList.toggle("in-review", name === "review");
    wb.classList.toggle("in-delivery", name === "dossier");
    if (leavingReview || leavingDelivery || name === "review" || name === "dossier") { syncResponsiveRails(true); }
    if (name === "review") {
      dossierRequest += 1;
      clearError();
      byId("review-heading").focus();
      return loadReview(conflictId);
    }
    if (document.activeElement === document.body) { document.querySelector(".tab.active").focus(); }
    if (name === "dossier") {
      byId("delivery-heading").focus({ preventScroll: true });
      byId("tab-dossier").firstElementChild.scrollTop = 0;
      return refreshDelivery();
    }
    if (state.targetId && (!state.payload || leavingReview)) { return refreshState(); }
    if (name === "overview") { fetchOverview(); }
    if (name === "visuals") { fetchVisuals(); }
    if (name === "timeline") { fetchTimeline(); }
    if (name === "graph" && state.cy) { state.cy.resize(); state.cy.fit(undefined, 40); }
  }

  function wire() {
    restoreThemeMode();
    applyChecklistUI();
    var settings = byId("settings-menu");
    document.addEventListener("click", function (event) {
      if (!settings.contains(event.target) || event.target.closest("button")) { settings.open = false; }
    });
    document.addEventListener("focusin", function (event) {
      if (!settings.contains(event.target)) { settings.open = false; }
    });
    byId("open-auth-token").addEventListener("click", function () { openAuthTokenModal(""); });
    byId("nav-cases").addEventListener("click", showInbox);
    byId("back-to-inbox").addEventListener("click", showInbox);
    byId("nav-evidence").addEventListener("click", function () { activateTab("overview"); });
    byId("review-refresh").addEventListener("click", function () { loadReview(); });
    byId("review-cancel").addEventListener("click", cancelReview);
    byId("ledger-search").addEventListener("input", renderLedger);
    byId("ledger-filter").addEventListener("change", renderLedger);
    byId("inbox-new-case").addEventListener("click", openNewInvestigationModal);
    byId("inbox-refresh").addEventListener("click", refreshCases);
    byId("inbox-reset").addEventListener("click", resetInboxFilters);
    byId("inbox-clear").addEventListener("click", resetInboxFilters);
    document.querySelectorAll(".inbox-filters button").forEach(function (button) {
      button.addEventListener("click", function () {
        inboxFilter = button.dataset.filter;
        renderInbox();
      });
    });
    ["inbox-search", "case-filter"].forEach(function (id) {
      byId(id).addEventListener("input", function (event) { syncCaseSearch(event.target.value); });
    });
    byId("intake").addEventListener("submit", startInvestigation);
    byId("run-pivot").addEventListener("click", runNextPivot);
    var batchBtn = byId("run-batch-pivots");
    if (batchBtn) { batchBtn.addEventListener("click", runBatchPivots); }
    var clearButton = byId("clear-form");
    if (clearButton) { clearButton.addEventListener("click", clearForm); }

    var openNewBtn = byId("open-new-investigation");
    if (openNewBtn) { openNewBtn.addEventListener("click", openNewInvestigationModal); }
    var openEmptyNewBtn = byId("btn-empty-new-inv");
    if (openEmptyNewBtn) { openEmptyNewBtn.addEventListener("click", openNewInvestigationModal); }
    var openGraphNewBtn = byId("btn-graph-new-inv");
    if (openGraphNewBtn) { openGraphNewBtn.addEventListener("click", openNewInvestigationModal); }
    var closeNewBtn = byId("close-new-investigation");
    if (closeNewBtn) { closeNewBtn.addEventListener("click", closeNewInvestigationModal); }
    var newModal = byId("new-investigation-modal");
    if (newModal) {
      newModal.addEventListener("click", function (event) {
        if (event.target === newModal) { closeNewInvestigationModal(); }
      });
    }

    var activeReconBox = byId("in-active");
    if (activeReconBox) {
      activeReconBox.addEventListener("change", function () {
        if (activeReconBox.checked) {
          activeReconBox.checked = false;
          openScopeAuthModal();
        }
      });
    }
    var confirmScopeBtn = byId("confirm-scope-auth");
    if (confirmScopeBtn) {
      confirmScopeBtn.addEventListener("click", function () { closeScopeAuthModal(true); });
    }
    var cancelScopeBtn = byId("cancel-scope-auth");
    if (cancelScopeBtn) {
      cancelScopeBtn.addEventListener("click", function () { closeScopeAuthModal(false); });
    }
    var scopeModal = byId("scope-auth-modal");
    if (scopeModal) {
      scopeModal.addEventListener("click", function (event) {
        if (event.target === scopeModal) { closeScopeAuthModal(false); }
      });
    }
    var presetBar = byId("intake-presets");
    if (presetBar) {
      presetBar.addEventListener("click", function (event) {
        var btn = event.target && event.target.closest ? event.target.closest("[data-preset]") : null;
        if (btn) { setIntakePreset(btn.getAttribute("data-preset")); }
      });
    }
    var zoomIn = byId("zoom-in");
    if (zoomIn) { zoomIn.addEventListener("click", function () { zoomGraph(1.18); }); }
    var zoomOut = byId("zoom-out");
    if (zoomOut) { zoomOut.addEventListener("click", function () { zoomGraph(0.85); }); }
    var zoomReset = byId("zoom-reset");
    if (zoomReset) { zoomReset.addEventListener("click", resetGraphView); }
    var toggleEngine = byId("toggle-graph-engine");
    if (toggleEngine) {
      toggleEngine.addEventListener("click", function () {
        var canCy = typeof window.cytoscape === "function";
        if (!canCy) { state.graphView.renderer = "svg"; }
        else {
          var currentlyCy = state.graphView.renderer !== "svg";
          state.graphView.renderer = currentlyCy ? "svg" : "cy";
        }
        syncGraphRendererVisibility();
        if (state.payload) { renderGraph(state.payload); }
      });
    }
    var clusterSel = byId("cluster-filter");
    if (clusterSel) {
      clusterSel.addEventListener("change", function () {
        state.graphView.cluster = clusterSel.value || "";
        if (state.payload) { renderGraph(state.payload); }
      });
    }
    var clearPathBtn = byId("clear-path-btn");
    if (clearPathBtn) { clearPathBtn.addEventListener("click", clearShortestPath); }
    var nodeSearch = byId("node-search");
    if (nodeSearch) {
      nodeSearch.addEventListener("input", function () {
        state.graphView.search = nodeSearch.value || "";
        if (state.payload) { renderGraph(state.payload); }
      });
    }
    var showHypotheses = byId("show-hypotheses");
    if (showHypotheses) {
      showHypotheses.addEventListener("change", function () {
        state.graphView.showHypotheses = !!showHypotheses.checked;
        if (state.payload) { renderGraph(state.payload); }
      });
    }
    var showEdgeLabels = byId("show-edge-labels");
    if (showEdgeLabels) {
      showEdgeLabels.addEventListener("change", function () {
        state.graphView.showEdgeLabels = !!showEdgeLabels.checked;
        if (state.payload) { renderGraph(state.payload); }
      });
    }
    configureGraphInteraction();
    if (typeof window.ResizeObserver === "function" && byId("cy-graph")) {
      var ro = new window.ResizeObserver(function () { scheduleCyResize(); });
      ro.observe(byId("cy-graph"));
    }

    var toggleLeft = byId("toggle-left-rail");
    if (toggleLeft) {
      toggleLeft.addEventListener("click", function () {
        byId("workbench").classList.toggle("rail-left-collapsed");
        syncRailButtons();
        scheduleCyResize();
      });
    }
    var toggleRight = byId("toggle-right-rail");
    if (toggleRight) {
      toggleRight.addEventListener("click", function () {
        byId("workbench").classList.toggle("rail-right-collapsed");
        syncRailButtons();
        scheduleCyResize();
      });
    }
    window.addEventListener("resize", function () {
      syncResponsiveRails(false);
      scheduleCyResize();
    });
    var themeSelect = byId("theme-select");
    if (themeSelect) {
      themeSelect.addEventListener("change", function () { applyTheme(themeSelect.value); });
      darkPreference.addEventListener("change", function () {
        if (themeSelect.value === "system") { applyTheme("system"); }
      });
    }

    var loadDemoBtn = byId("btn-load-demo");
    if (loadDemoBtn) { loadDemoBtn.addEventListener("click", loadDemoCase); }
    var extraDemoBtns = document.querySelectorAll(".js-load-demo");
    for (var di = 0; di < extraDemoBtns.length; di += 1) {
      extraDemoBtns[di].addEventListener("click", loadDemoCase);
    }

    var dismissChecklistBtn = byId("dismiss-quickstart");
    if (dismissChecklistBtn) { dismissChecklistBtn.addEventListener("click", dismissChecklist); }
    var exportBundleBtn = byId("export-bundle-btn");
    if (exportBundleBtn) { exportBundleBtn.addEventListener("click", exportCaseBundle); }
    var dosExportBundleBtn = byId("dossier-export-bundle");
    if (dosExportBundleBtn) { dosExportBundleBtn.addEventListener("click", exportCaseBundle); }

    var bundleFileInput = byId("bundle-file-input");
    if (bundleFileInput) {
      bundleFileInput.addEventListener("change", function () {
        if (bundleFileInput.files && bundleFileInput.files[0]) {
          importCaseBundleFile(bundleFileInput.files[0]);
          bundleFileInput.value = "";
        }
      });
    }
    var importBundleBtn = byId("import-bundle-btn");
    if (importBundleBtn && bundleFileInput) {
      importBundleBtn.addEventListener("click", function () { bundleFileInput.click(); });
    }
    var importEmptyBtn = byId("btn-import-bundle-empty");
    if (importEmptyBtn && bundleFileInput) {
      importEmptyBtn.addEventListener("click", function () { bundleFileInput.click(); });
    }

    var visUploadForm = byId("visual-upload-form");
    if (visUploadForm) { visUploadForm.addEventListener("submit", uploadVisualFile); }

    var openToolsBtn = byId("open-tools-modal");
    if (openToolsBtn) { openToolsBtn.addEventListener("click", function () { openToolsModal(""); }); }
    var openToolsDrawerBtn = byId("open-tools-drawer-btn");
    if (openToolsDrawerBtn) { openToolsDrawerBtn.addEventListener("click", function () { openToolsModal(""); }); }
    var miniStatBtns = document.querySelectorAll("[data-open-tools]");
    for (var msi = 0; msi < miniStatBtns.length; msi += 1) {
      miniStatBtns[msi].addEventListener("click", function (ev) {
        openToolsModal(ev.currentTarget.getAttribute("data-open-tools"));
      });
    }
    var closeToolsBtn = byId("close-tools-modal");
    if (closeToolsBtn) { closeToolsBtn.addEventListener("click", closeToolsModal); }
    var toolsModal = byId("tools-modal");
    if (toolsModal) {
      toolsModal.addEventListener("click", function (event) {
        if (event.target === toolsModal) { closeToolsModal(); }
      });
    }
    var toolsModalKeys = byId("tools-modal-keys-btn");
    if (toolsModalKeys) {
      toolsModalKeys.addEventListener("click", function () {
        closeToolsModal();
        openApiKeys();
      });
    }

    var openCmdBtn = byId("open-cmd-palette");
    if (openCmdBtn) { openCmdBtn.addEventListener("click", openCommandPalette); }
    var closeCmdBtn = byId("close-cmd-palette");
    if (closeCmdBtn) { closeCmdBtn.addEventListener("click", closeCommandPalette); }
    var cmdModal = byId("cmd-palette-modal");
    if (cmdModal) {
      cmdModal.addEventListener("click", function (event) {
        if (event.target === cmdModal) { closeCommandPalette(); }
      });
    }
    var cmdInput = byId("cmd-palette-input");
    if (cmdInput) {
      cmdInput.addEventListener("input", function () {
        cmdSelectedIdx = 0;
        renderCommandPaletteResults();
      });
      cmdInput.addEventListener("keydown", function (event) {
        if (event.key === "ArrowDown") {
          event.preventDefault();
          if (cmdFiltered.length) {
            cmdSelectedIdx = (cmdSelectedIdx + 1) % cmdFiltered.length;
            renderCommandPaletteResults();
          }
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          if (cmdFiltered.length) {
            cmdSelectedIdx = (cmdSelectedIdx - 1 + cmdFiltered.length) % cmdFiltered.length;
            renderCommandPaletteResults();
          }
        } else if (event.key === "Enter") {
          event.preventDefault();
          var chosen = cmdFiltered[cmdSelectedIdx];
          if (chosen) {
            closeCommandPalette();
            markChecklistStep(3);
            chosen.run();
          }
        }
      });
    }

    var openMcpBtn = byId("open-mcp-modal");
    if (openMcpBtn) { openMcpBtn.addEventListener("click", openMcpSetup); }
    var openMcpEmptyBtn = byId("btn-open-mcp-empty");
    if (openMcpEmptyBtn) { openMcpEmptyBtn.addEventListener("click", openMcpSetup); }
    var closeMcpBtn = byId("close-mcp-setup");
    if (closeMcpBtn) { closeMcpBtn.addEventListener("click", closeMcpSetup); }
    var mcpModal = byId("mcp-setup-modal");
    if (mcpModal) {
      mcpModal.addEventListener("click", function (event) {
        if (event.target === mcpModal) { closeMcpSetup(); }
      });
    }
    var mcpTabs = byId("mcp-client-tabs");
    if (mcpTabs) {
      mcpTabs.addEventListener("click", function (event) {
        var btn = event.target && event.target.closest ? event.target.closest("[data-mcp-client]") : null;
        if (btn) { fetchMcpConfig(btn.getAttribute("data-mcp-client")); }
      });
    }
    var copyMcpBtn = byId("copy-mcp-config-btn");
    if (copyMcpBtn) {
      copyMcpBtn.addEventListener("click", function () {
        var pre = byId("mcp-config-pre");
        copyTextToClipboard(pre ? pre.textContent : "", byId("mcp-copy-status"));
      });
    }

    document.addEventListener("keydown", function (event) {
      if ((event.ctrlKey || event.metaKey) && String(event.key || "").toLowerCase() === "k") {
        event.preventDefault();
        var cm = byId("cmd-palette-modal");
        if (cm && !cm.hidden) { closeCommandPalette(); }
        else { openCommandPalette(); }
      } else if (event.key === "Escape") {
        if (settings.open) {
          settings.open = false;
          settings.querySelector("summary").focus();
        }
        closeCommandPalette();
        closeMcpSetup();
        closeApiKeys();
        closeToolsModal();
        closeNewInvestigationModal();
        closeAuthTokenModal();
        var sm = byId("scope-auth-modal");
        if (sm && !sm.hidden) { closeScopeAuthModal(false); }
      }
    });

    var dosModeR = byId("dossier-mode-rendered");
    if (dosModeR) { dosModeR.addEventListener("click", function () { setDossierMode("rendered"); }); }
    var dosModeRaw = byId("dossier-mode-raw");
    if (dosModeRaw) { dosModeRaw.addEventListener("click", function () { setDossierMode("raw"); }); }
    wireDelivery();

    var caseSelect = byId("case-select");
    if (caseSelect) {
      caseSelect.addEventListener("change", function () {
        if (caseSelect.value) { openCaseFromInbox(caseSelect.value); }
      });
    }
    var refreshCasesBtn = byId("refresh-cases-btn");
    if (refreshCasesBtn) { refreshCasesBtn.addEventListener("click", refreshCases); }
    var diffBtn = byId("run-diff-btn");
    if (diffBtn) { diffBtn.addEventListener("click", runCaseDiff); }
    var refreshTlBtn = byId("refresh-timeline-btn");
    if (refreshTlBtn) { refreshTlBtn.addEventListener("click", fetchTimeline); }
    var refreshToolsBtn = byId("refresh-tools-btn");
    if (refreshToolsBtn) { refreshToolsBtn.addEventListener("click", refreshToolsHealth); }
    var runDoctorBtn = byId("run-doctor-btn");
    if (runDoctorBtn) { runDoctorBtn.addEventListener("click", runDoctorCheck); }

    var aiModeSel = byId("ai-mode-select");
    if (aiModeSel) {
      aiModeSel.addEventListener("change", function () {
        saveAiConfig({ mode: aiModeSel.value });
      });
    }
    var saveAiBtn = byId("save-ai-config");
    if (saveAiBtn) { saveAiBtn.addEventListener("click", function () { saveAiConfig(null); }); }
    var probeAiBtn = byId("refresh-ai-status");
    if (probeAiBtn) { probeAiBtn.addEventListener("click", function () { refreshAiStatus(true); }); }
    var aiRailPreset = byId("ai-preset");
    if (aiRailPreset) {
      aiRailPreset.addEventListener("change", function () {
        var preset = aiRailPreset.value;
        if (byId("ai-enabled")) { byId("ai-enabled").checked = preset !== "disabled"; }
      });
    }
    var reflectBtn = byId("run-reflect-btn");
    if (reflectBtn) { reflectBtn.addEventListener("click", runCaseReflection); }
    var reflectQuickBtn = byId("run-reflect-quick");
    if (reflectQuickBtn) { reflectQuickBtn.addEventListener("click", runCaseReflection); }
    var mediaBtn = byId("analyze-media-btn");
    if (mediaBtn) { mediaBtn.addEventListener("click", analyzeMedia); }
    var inspectPivotBtn = byId("inspect-pivot-btn");
    if (inspectPivotBtn) { inspectPivotBtn.addEventListener("click", pivotSelectedEntity); }
    var setPathSrcBtn = byId("set-path-source-btn");
    if (setPathSrcBtn) {
      setPathSrcBtn.addEventListener("click", function () {
        if (!state.selectedNode) { return; }
        state.pathSourceId = state.selectedNode.id;
        setText("path-status-line", "Path source: " + state.selectedNode.value);
        var dstBtn = byId("find-path-btn");
        if (dstBtn) { dstBtn.disabled = true; }
      });
    }
    var findPathBtn = byId("find-path-btn");
    if (findPathBtn) { findPathBtn.addEventListener("click", findShortestPath); }
    var openKeys = byId("open-api-keys");
    if (openKeys) { openKeys.addEventListener("click", openApiKeys); }
    var closeKeys = byId("close-api-keys");
    if (closeKeys) { closeKeys.addEventListener("click", closeApiKeys); }
    var saveKeys = byId("save-api-keys");
    if (saveKeys) { saveKeys.addEventListener("click", saveApiKeys); }
    document.querySelectorAll("[data-cred-delete]").forEach(function (btn) {
      btn.addEventListener("click", function () { deleteApiCredential(btn.getAttribute("data-cred-delete")); });
    });
    document.querySelectorAll("[data-cred-test]").forEach(function (btn) {
      btn.addEventListener("click", function () { testApiCredential(btn.getAttribute("data-cred-test")); });
    });
    var revConfirm = byId("confirm-reverse-search");
    if (revConfirm) { revConfirm.addEventListener("click", submitReverseImageSearch); }
    var revCancel = byId("cancel-reverse-search");
    if (revCancel) { revCancel.addEventListener("click", closeReverseImageModal); }
    var renameCaseBtn = byId("btn-rename-case");
    if (renameCaseBtn) {
      renameCaseBtn.addEventListener("click", function () {
        if (!state.targetId) { return; }
        var newTitle = window.prompt("New title for " + state.targetId + ":", "");
        if (!newTitle || !newTitle.trim()) { return; }
        api("/api/investigations/" + encodeURIComponent(state.targetId), {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ title: newTitle.trim() })
        }).then(function () { return refreshCases(); }).catch(function (err) { showError(err); });
      });
    }
    var cancelCaseBtn = byId("btn-cancel-case");
    if (cancelCaseBtn) {
      cancelCaseBtn.addEventListener("click", function () {
        if (!state.targetId) { return; }
        api("/api/investigations/" + encodeURIComponent(state.targetId) + "/cancel", { method: "POST" })
          .then(function () { return refreshState(); })
          .catch(function (err) { showError(err); });
      });
    }
    var deleteCaseBtn = byId("btn-delete-case");
    if (deleteCaseBtn) {
      deleteCaseBtn.addEventListener("click", function () {
        if (!state.targetId || !window.confirm("Delete investigation " + state.targetId + " permanently?")) { return; }
        var delId = state.targetId;
        api("/api/investigations/" + encodeURIComponent(delId), { method: "DELETE" })
          .then(function () {
            if (delId !== state.targetId) { return refreshCases(); }
            state.targetId = null;
            clearCaseViews();
            updateDownloads();
            setText("target-label", "no active case");
            return showInbox();
          }).catch(function (err) { showError(err); });
      });
    }
    var modal = byId("api-keys-modal");
    if (modal) {
      modal.addEventListener("click", function (event) {
        if (event.target === modal) { closeApiKeys(); }
      });
    }
    var tabs = document.querySelectorAll(".tab");
    for (var index = 0; index < tabs.length; index += 1) {
      tabs[index].addEventListener("click", function (event) {
        activateTab(event.currentTarget.getAttribute("data-tab"));
      });
    }
    var cyScript = byId("cytoscape-vendor-script");
    if (cyScript) {
      cyScript.addEventListener("load", function () {
        if (state.payload) { renderGraph(state.payload); }
        else { syncGraphRendererVisibility(); }
      });
    }
    ["md", "json", "html"].forEach(function (format) {
      var dlLink = byId("download-" + format);
      if (dlLink) {
        dlLink.addEventListener("click", function (ev) {
          var href = dlLink.getAttribute("href") || "";
          if (!state.targetId || href === "#") { return; }
          ev.preventDefault();
          downloadAuthenticated(reportUrl(format), "dossier-" + state.targetId + "." + format);
        });
      }
    });
    var authForm = byId("auth-token-form");
    if (authForm) { authForm.addEventListener("submit", submitAuthToken); }
    var authCancelBtn = byId("auth-token-cancel");
    if (authCancelBtn) { authCancelBtn.addEventListener("click", closeAuthTokenModal); }
    var authModal = byId("auth-token-modal");
    if (authModal) {
      authModal.addEventListener("click", function (ev) {
        if (ev.target === authModal) { closeAuthTokenModal(); }
      });
    }
    var authBannerBtn = byId("auth-banner-unlock-btn");
    if (authBannerBtn) {
      authBannerBtn.addEventListener("click", function () { openAuthTokenModal(""); });
    }
    var authLockBtn = byId("auth-lock-btn");
    if (authLockBtn) { authLockBtn.addEventListener("click", lockWorkbenchSession); }
    var scanImportBtn = byId("btn-scan-import");
    if (scanImportBtn) { scanImportBtn.addEventListener("click", uploadCaseScan); }
    syncResponsiveRails(true);
    syncAuthControls();
    syncScanImportVisibility();
    updateDownloads();
    refreshCases();
    syncGraphRendererVisibility();
    setDossierMode("rendered");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wire);
  } else {
    wire();
  }
  window.sample = { state, activateTab, updateDownloads, lockWorkbenchSession };
})();
