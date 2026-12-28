// Offline mission regression. Run with Playwright on NODE_PATH and optional SHOTS_DIR.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("playwright");

const hub = path.resolve(__dirname, "../hub");
const read = name => fs.readFileSync(path.join(hub, "static/workbench", name), "utf8").trim();
const version = fs.readFileSync(path.join(hub, "__init__.py"), "utf8").match(/__version__ = "([^"]+)"/)[1];
const WORKBENCH_HTML = read("index.html").replace("__HUB_VERSION__", version)
  .replace("/* __WORKBENCH_CSS__ */", () => read("styles.css"))
  .replace("/* __WORKBENCH_JS__ */", () => read("app.js"));
const shots = process.env.SHOTS_DIR || fs.mkdtempSync(path.join(os.tmpdir(), "mission-"));
fs.mkdirSync(shots, { recursive: true });
const origin = "http://127.0.0.1:4173";
const sha = data => crypto.createHash("sha256").update(data).digest("hex");
const defaults = { report_redact_pii: true, include_archive: false, archive_redact_pii: true, keep_stripped_media: false };
const selection = { audience: "client_redacted", ...defaults };
const reason = "Both records predate the office move.";
const stamp = "2026-12-14T10:05:00Z";
const limit = "A receipt covers the exact delivered bytes only. Any edit requires fresh review approval and attestation.";
const prefix = "dlv_0123456789abcdef";
const publicKey = Buffer.alloc(32, 11).toString("base64");
const roeKey = Buffer.alloc(32, 22).toString("base64");
const conditions = {
  needs_review: "Review open disagreement", ready_to_prepare: "Prepare approved delivery",
  check_case: "Inspect case integrity", review_changes: "Review changes since approval",
  review_report: "Review report selection", in_progress: "Wait for run or cancel"
};

function summaries(count) {
  const titles = ["Harbor office relocation", "Northwind supplier review", "Cedar archive import",
    "Meridian policy update", "Juniper annual review", "Alder research notes"];
  return Array.from({ length: count }, (_, i) => {
    const review_state = Object.keys(conditions)[i % titles.length];
    return {
      target_id: "case-" + String(i + 1).padStart(3, "0"),
      display_title: titles[i % titles.length] + (i < titles.length ? "" : " · " + (i + 1)),
      last_meaningful_update: new Date(Date.parse(stamp) - 3600000 * i).toISOString(),
      review_state, run_status: review_state === "in_progress" ? "active" : "completed",
      open_conflict_count: review_state === "needs_review" ? 1 : 0,
      reportable_claim_count: 9 + i, stored_claim_count: 14 + i, next_action: conditions[review_state],
      error_detail: review_state === "check_case" ? "Case database unavailable" : null
    };
  });
}

function claim(side, excluded) {
  const a = side === "a";
  const source = a ? "directory.example" : "records.example";
  const address = a ? "88 Harbor Road" : "12 Market Street";
  return {
    claim_id: side, subject_label: "Harbor offices", predicate: "Registered address", object_display: address,
    status: "CONTRADICTED", confidence: 0.63, assessment_policy_version: "2.0.0",
    direct: true, independent_origins: [source], canonical_origin_count: 1, excluded_from_report: excluded,
    contributing_records: [{ artifact_id: "record-" + side, canonical_origin: source, source_tool: "directory",
      direct: true, directness_basis: "Address on record", reliability: 0.8, reliability_basis: "Public filing",
      snippet: "Recorded address — " + address, observed_at: stamp }],
    artifact_refs: [{ artifact_id: "record-" + side, source_tool: "directory", availability: "exact_match",
      recorded_sha256: sha(address), byte_match: true, transformation: "none" }]
  };
}

function caseReview(model, target, settings) {
  const partial = target === "case-003";
  const dispute = target === "case-001";
  const excluded = dispute && !!model.exclusion;
  const fingerprint = sha(JSON.stringify([target, settings, model.revision, excluded]));
  const approved = target === "case-002" || model.approved === fingerprint;
  const status = partial ? "check_case" : dispute && !excluded ? "needs_review" : approved
    ? "ready_to_prepare" : model.approved ? "review_changes" : "review_report";
  const { audience, ...redaction_profile } = settings;
  const snapshot = {
    decisions_revision: model.decisionsRevision,
    target_id: target, review_state: status, snapshot_fingerprint: fingerprint, audience, redaction_profile,
    run_status: "completed", approved, approved_at: approved || model.approved ? stamp : null,
    stale_reasons: status === "review_changes" ? ["Claim revision changed", "Report selection changed"] : [],
    integrity_issues: partial ? ["Missing evidence file · record-17"] : [],
    limitations: partial ? ["Two metadata-only artifacts", "One legacy assessment"] : ["One metadata-only artifact"],
    conflict_dispositions: dispute ? [{ contradiction_id: "conflict-7", claim_a: "a", claim_b: "b", excluded, resolved: false }] : [],
    excluded_conflicts: excluded ? [{ ...model.exclusion, recorded_at: stamp, excluded_claim_ids: ["a", "b"] }] : []
  };
  return { status: "ok", target_id: target, snapshot, claims: dispute ? [claim("a", excluded), claim("b", excluded)] : [] };
}

function reportText(format, redact, excluded, prepared) {
  const title = prepared ? "Prepared report — Harbor offices" : "Working report — Harbor offices";
  const contact = redact ? "Contact withheld" : "Morgan Lee";
  const address = excluded ? "Disputed addresses excluded" : "88 Harbor Road";
  if (format === "html") {
    return "<!doctype html><html><body><main><h1>" + title + "</h1><p>" + contact + "</p><p>" + address +
      "</p><script>throw Error('active report')</script><img src='/never-load' alt='untrusted'></main></body></html>\n";
  }
  if (format === "json") return JSON.stringify({ title, contact, address }, null, 2) + "\n";
  return "# " + title + "\n\n" + contact + "\n\n## Findings\n\n| Topic | Result |\n| --- | --- |\n| Address | " + address + " |\n";
}

function preparedPackage(body, snapshot) {
  function file(role, format, type, content) {
    const bytes = Buffer.from(content);
    return { role, filename: prefix + "." + format, format, media_type: type, bytes: bytes.length,
      sha256: sha(bytes), data_base64: bytes.toString("base64") };
  }
  const files = [file("report", body.fmt, { md: "text/markdown", json: "application/json", html: "text/html" }[body.fmt],
    reportText(body.fmt, body.report_redact_pii, snapshot.excluded_conflicts.length, true))];
  if (body.include_archive) files.push(file("archive", "osintcase.zip", "application/zip", [80, 75, 0, 255, 1]));
  const result = { status: "complete", delivery_id: prefix, snapshot, files, draft: body.allow_draft,
    receipt_issued: body.sign, trust_status: body.sign ? "signer_unconfirmed" : "unsigned", limitation_statement: limit };
  if (body.sign) Object.assign(result, {
    signer_key_id: "ed25519:0123456789abcdef", receipt_filename: prefix + ".receipt.json",
    receipt_json: JSON.stringify({ delivery_id: prefix, note: "synthetic — exact bytes" }, null, 2) + "\n",
    signature_filename: prefix + ".receipt.sig", signature_b64: Buffer.alloc(64, 33).toString("base64")
  });
  return result;
}

function verification(status, ext = "html") {
  const changed = status === "changed_file";
  const loose = status === "missing_receipt";
  const missing = status === "missing_file";
  const invalid = ["invalid_signature", "unsupported_version", "invalid"].includes(status);
  const report = "brief." + ext;
  const match = loose || missing || invalid ? null : !changed;
  return {
    overall_status: status, valid: status === "valid_trusted", conditions: [status],
    signature_status: invalid ? "invalid_signature" : loose || status === "signer_unconfirmed" ? status : "valid_trusted",
    report_result: {
      status: loose ? "unreceipted" : invalid ? "invalid" : status === "unexpected_extra_file" ? "valid_trusted" : status,
      filename: report, bytes_match: match, sha256_match: match, errors: changed ? ["Report bytes changed"] : []
    },
    archive_result: {
      status: "valid_trusted", filename: "proof.osintcase.zip", bytes_match: loose ? null : true, sha256_match: loose ? null : true,
      bundle_verification: { valid: true, trust_status: "verified_trusted", chain_event_count: loose ? 3 : 0, roe_present: loose }
    },
    missing_files: missing ? [report] : [], changed_files: changed ? [report] : [],
    extra_files: status === "unexpected_extra_file" ? ["notes.txt"] : [],
    errors: invalid ? ["Receipt rejected"] : [], warnings: [], notices: [],
    audit_events_supplied: loose, authorization_document_supplied: loose,
    original_evidence_unavailable: true, limitation_statement: limit
  };
}

// One slow response can be held until the next selection has finished, without timing sleeps.
function holdRequest(model, endpoint) {
  let release;
  const wait = new Promise(resolve => { release = resolve; });
  const started = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("No request received for " + endpoint)), 8000);
    timer.unref();
    model.hold = { endpoint, wait, started() { clearTimeout(timer); resolve(); } };
  });
  return { started, release };
}

async function waitForRelease(model) {
  const hold = model.hold;
  model.hold = null;
  hold.started();
  await hold.wait;
}

async function fixtures(page) {
  const model = { count: 0, revision: 1, decisionsRevision: 0, requests: [], failures: [], verification: verification("valid_trusted") };
  page.on("pageerror", error => model.failures.push(error.message));
  await page.addInitScript(() => {
    const fetchData = window.fetch;
    window.reviewAborts = 0;
    window.fetch = function (url, options) {
      if (String(url).includes("/review") && options?.signal) {
        options.signal.addEventListener("abort", () => { window.reviewAborts += 1; });
      }
      return fetchData.call(window, url, options);
    };
    window.print = () => {
      const state = document.body.dataset;
      state.printed = String(Number(state.printed || 0) + 1);
    };
  });
  await page.route("**/*", async route => {
    const req = route.request();
    const url = new URL(req.url());
    const pathname = url.pathname;
    const method = req.method();
    const body = req.postData() ? req.postDataJSON() : null;
    const query = Object.fromEntries(url.searchParams);
    const json = (json, status = 200) => route.fulfill({ json, status });
    model.requests.push({ method, pathname, query, body });
    if (url.origin !== origin) {
      model.failures.push("Unexpected external request " + url.origin);
      return route.abort();
    }
    if (pathname === "/") return route.fulfill({ contentType: "text/html", body: WORKBENCH_HTML });
    if (pathname === "/static/vendor/cytoscape.min.js") {
      return route.fulfill({ path: path.join(hub, pathname), contentType: "text/javascript" });
    }
    if (pathname === "/api/investigations/summaries") return json({ status: "ok", cases: summaries(model.count) });
    if (pathname === "/api/tools" || pathname === "/api/ai/status") return json({ status: "ok", tools: [], providers: [] });
    if (pathname === "/api/delivery/verify" && method === "POST") {
      model.verified = body;
      return model.lock ? json({ detail: "Locked" }, 401) : json(model.verification);
    }
    const target = pathname.split("/")[3];
    if (pathname.endsWith("/review") && method === "GET") {
      if (model.reviewUnavailable) return json({ detail: "Review data unavailable" }, 503);
      const settings = query.audience ? { audience: query.audience } : { ...selection };
      for (const key of Object.keys(defaults)) if (key in query) settings[key] = query[key] === "true";
      const data = caseReview(model, target, settings);
      if (model.hold?.endpoint === "review") {
        data.snapshot.integrity_issues = ["Obsolete response"];
        await waitForRelease(model);
      }
      return json(data);
    }
    if (pathname.endsWith("/review/exclusions") && method === "POST") {
      if (body.expected_revision !== model.decisionsRevision) return json({ detail: "Stale review" }, 409);
      model.decisionsRevision += 1;
      model.exclusion = body;
      return json({ status: "ok" });
    }
    if (pathname.endsWith("/review/exclusions/conflict-7") && method === "DELETE") {
      if (query.expected_revision !== String(model.decisionsRevision)) return json({ detail: "Stale review" }, 409);
      model.decisionsRevision += 1;
      model.exclusion = null;
      return json({ status: "ok" });
    }
    if (pathname.endsWith("/report")) {
      if (model.interrupt) return route.abort("connectionreset");
      if (model.hold?.endpoint === "report") await waitForRelease(model);
      return route.fulfill({ body: reportText(query.format, query.redact_pii === "true", model.exclusion, false) });
    }
    if (pathname.endsWith("/review/approve") && method === "POST") {
      model.approval = body;
      if (model.conflict) return json({ detail: "Open conflicts prevent approval" }, 409);
      if (body.expected_revision !== model.decisionsRevision) return json({ detail: "Stale review" }, 409);
      model.decisionsRevision += 1;
      model.approved = body.expected_snapshot_fingerprint;
      return json(caseReview(model, target, { audience: body.audience, ...body.redaction_profile }));
    }
    if (pathname.endsWith("/delivery/prepare") && method === "POST") {
      if (body.expected_revision !== model.decisionsRevision) return json({ detail: "Stale review" }, 409);
      model.preparation = body;
      if (model.stale) {
        model.revision += 1;
        return json({ detail: "Snapshot fingerprint mismatch" }, 409);
      }
      if (body.fmt === "pdf") return json({ detail: "PDF license required" }, 402);
      if (body.fmt === "docx") return json({ detail: "DOCX renderer unavailable" }, 501);
      if (model.noKey) return json({ detail: "AI_OSINT_HUB_SIGNING_KEY_PATH is not configured" }, 400);
      const settings = { audience: body.audience };
      for (const key of Object.keys(defaults)) settings[key] = body[key];
      model.prepared = preparedPackage(body, caseReview(model, target, settings).snapshot);
      return json(model.prepared);
    }
    model.failures.push("Unexpected request " + method + " " + pathname);
    return json({ detail: "Unmapped fixture" }, 404);
  });
  return model;
}

async function measure(page, fn, argument) {
  const handle = await page.waitForFunction(fn, argument);
  try { return await handle.jsonValue(); } finally { await handle.dispose(); }
}

async function tabTo(page, selector, backward = false) {
  for (let i = 0; i < 32; i += 1) {
    if (await page.locator(selector + ":focus").count()) return;
    await page.keyboard.press(backward ? "Shift+Tab" : "Tab");
  }
  assert.fail("Keyboard could not reach " + selector);
}

async function checkReflow(page) {
  const overflow = await measure(page, () => {
    const nodes = document.querySelectorAll("html,body,.page-width,.panel-body,.delivery-card,.verify-cards section");
    return [...nodes].filter(el => el.clientWidth && getComputedStyle(el).visibility === "visible" && el.scrollWidth > el.clientWidth)
      .map(el => [el.id || el.className || el.nodeName, el.scrollWidth, el.clientWidth]);
  });
  assert.deepEqual(overflow, [], "Horizontal overflow at " + page.viewportSize().width + "px: " + JSON.stringify(overflow));
}

async function capture(page, name, width, height, top) {
  await page.setViewportSize({ width, height });
  if (top) {
    await page.waitForFunction(selector => {
      document.querySelector(selector).scrollIntoView({ block: "start" });
      return true;
    }, top);
  }
  await checkReflow(page);
  await page.screenshot({ path: path.join(shots, "e2e_" + name + ".png"), animations: "disabled" });
}

async function inbox(page, model) {
  await page.emulateMedia({ reducedMotion: "reduce", colorScheme: "dark" });
  await page.goto(origin);
  await page.waitForSelector("#inbox-empty");
  assert.equal(await page.getAttribute("html", "data-theme"), "clean-light");
  assert.equal(await page.locator(".inbox-row").count(), 0);
  for (const count of [1, 100]) {
    model.count = count;
    await page.click("#inbox-refresh");
    await page.waitForFunction(n => document.querySelectorAll(".inbox-row").length === n, count);
    if (count === 1) {
      await page.fill("#inbox-search", "unmatched");
      await page.waitForSelector("#inbox-no-match");
      await page.click("#inbox-clear");
      assert.equal(await page.locator(".inbox-row").count(), 1);
    }
  }
  await capture(page, "inbox_1440", 1440, 900);
  const timing = await measure(page, () => {
    const input = document.querySelector("#inbox-search");
    const start = performance.now();
    input.value = "case-100";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    const height = document.querySelector("#inbox-table").offsetHeight;
    return { ms: performance.now() - start, height, count: document.querySelectorAll(".inbox-row").length };
  });
  assert.equal(timing.count, 1);
  assert.ok(timing.height > 0 && timing.ms < 150, "Filter took " + timing.ms + "ms");
  assert.match(await page.textContent("#inbox-rows"), /case-100/);
  await page.click("#inbox-reset");
  await page.click('[data-filter="ready"]');
  assert.equal(await page.locator(".inbox-row").count(), 17);
  assert.equal(await page.locator(".inbox-row .ready").count(), 17);
  await page.click('[data-filter="all"]');
  assert.equal(await page.locator(".inbox-row").count(), 100);
  assert.equal(model.requests.filter(r => r.pathname.endsWith("/overview")).length, 0);
  assert.equal(model.requests.filter(r => r.pathname.endsWith("/summaries")).length, 3);
  console.log("Inbox 0 / 1 / 100, filter plus layout " + timing.ms.toFixed(1) + " ms, zero overview requests");
}

async function themes(page) {
  const explicit = ["clean-light", "warm-paper", "midnight-slate", "gruvbox-dark"];
  const ratios = {};
  for (const theme of explicit) {
    await page.selectOption("#theme-select", theme);
    await page.reload();
    await page.waitForSelector("#inbox-resume");
    assert.equal(await page.getAttribute("html", "data-theme"), theme);
    assert.equal(await page.inputValue("#theme-select"), theme);
    const styles = await measure(page, () => {
      function luminance(color) {
        const channels = color.match(/\d+/g).slice(0, 3).map(v => Number(v) / 255)
          .map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
        return channels[0] * 0.2126 + channels[1] * 0.7152 + channels[2] * 0.0722;
      }
      function contrast(selector) {
        const style = getComputedStyle(document.querySelector(selector));
        const fg = luminance(style.color);
        const bg = luminance(style.backgroundColor);
        return (Math.max(fg, bg) + 0.05) / (Math.min(fg, bg) + 0.05);
      }
      return { saved: localStorage.getItem("ai_osint_hub_theme"), body: contrast("body"), accent: contrast("#inbox-resume"),
        motion: matchMedia("(prefers-reduced-motion: reduce)").matches,
        duration: getComputedStyle(document.querySelector(".inbox-action")).transitionDuration };
    });
    assert.equal(styles.saved, theme);
    assert.ok(styles.motion && styles.duration === "0s");
    assert.ok(styles.body >= 4.5 && styles.accent >= 4.5, theme + " " + JSON.stringify(styles));
    ratios[theme] = [styles.body.toFixed(2), styles.accent.toFixed(2)];
  }
  await page.selectOption("#theme-select", "system");
  await page.reload();
  for (const colorScheme of ["dark", "light", "dark"]) {
    await page.emulateMedia({ colorScheme });
    await page.waitForSelector('html[data-theme="' + (colorScheme === "dark" ? "midnight-slate" : "clean-light") + '"]');
    assert.equal(await page.inputValue("#theme-select"), "system");
    assert.equal(await measure(page, () => localStorage.getItem("ai_osint_hub_theme")), "system");
  }
  await page.selectOption("#theme-select", "clean-light");
  await page.emulateMedia({ colorScheme: "light" });
  await page.waitForSelector("#inbox-table");
  console.log("Saved themes, system switching and reduced motion. Body / accent contrast", ratios);
}

async function review(page, model) {
  await tabTo(page, "#inbox-rows tr:first-child .inbox-action");
  await page.keyboard.press("Enter");
  await page.waitForSelector(".conflict-card");
  assert.equal(await page.locator(".winner-choices input").count(), 2);
  assert.equal(await page.locator(".winner-choices input:checked").count(), 0);
  assert.ok(await page.getByRole("button", { name: "Resolve conflict" }).isDisabled());
  await capture(page, "review_1280", 1280, 800);
  await tabTo(page, ".claim-side:first-child .claim-evidence summary");
  await page.keyboard.press("Enter");
  await page.waitForSelector(".claim-side .evidence-snippet");
  assert.match(await page.textContent(".claim-side .evidence-body"), /Recorded address — 88 Harbor Road/);
  const exclude = page.getByRole("button", { name: "Exclude from report" });
  await page.fill("#exclusion-reason-0", "  ");
  await exclude.click();
  assert.equal(await page.getAttribute("#exclusion-reason-0", "aria-invalid"), "true");
  assert.equal(model.exclusion, undefined);
  async function excludeDispute() {
    await page.fill("#exclusion-reason-0", reason);
    await exclude.click();
    await page.waitForSelector(".recorded-decision");
    assert.deepEqual(model.exclusion, { contradiction_id: "conflict-7", reason, expected_revision: model.decisionsRevision - 1 });
    assert.match(await page.textContent("#review-status"), /1 excluded from report/);
    assert.ok((await page.textContent(".recorded-decision")).includes(reason));
  }
  await excludeDispute();
  await page.getByRole("button", { name: "Restore to report" }).click();
  await exclude.waitFor();
  assert.equal(model.exclusion, null);
  assert.equal(await page.locator(".winner-choices input:checked").count(), 0);
  const held = holdRequest(model, "review");
  await page.click("#review-refresh");
  await held.started;
  const before = await measure(page, () => ({ count: window.reviewAborts }));
  await page.click("#review-cancel");
  await page.getByText(/Review loading cancelled/).waitFor();
  await page.click("#review-refresh");
  await exclude.waitFor();
  held.release();
  assert.ok(await measure(page, () => window.reviewAborts) > before.count);
  await excludeDispute();
  assert.doesNotMatch(await page.textContent("#review-status"), /Obsolete/);
  await tabTo(page, '.case-nav [data-tab="dossier"]', true);
  await page.keyboard.press("Enter");
  await page.waitForSelector("#delivery-snapshot");
  assert.equal(await page.getAttribute('.case-nav [data-tab="dossier"]', "aria-pressed"), "true");
  await tabTo(page, "#delivery-audience");
  console.log("Two keyboard activations to evidence, exclusion, restore and cancelled review passed");
}

async function checkCaseAndReadyRow(page, model) {
  await page.click("#back-to-inbox");
  model.reviewUnavailable = true;
  await page.locator(".inbox-action").nth(2).click();
  await page.getByText(/Review data unavailable/).waitFor();
  assert.match(await page.textContent("#review-status"), /Check case.*Case database unavailable/s);
  model.reviewUnavailable = false;
  await page.click("#review-refresh");
  await page.waitForSelector("#review-content");
  assert.match(await page.textContent("#review-status"), /Missing evidence file/);
  await page.click('[data-tab="dossier"]');
  await page.waitForSelector("#delivery-snapshot");
  assert.match(await page.textContent("#delivery-snapshot"), /Check case.*Missing evidence.*metadata-only.*legacy/s);
  assert.ok(await page.isDisabled("#delivery-approve"));
  assert.ok(await page.isDisabled("#delivery-prepare"));
  await page.click("#back-to-inbox");
  await page.locator(".inbox-action").nth(1).click();
  await page.waitForSelector("#delivery-snapshot .ready");
  assert.ok(await page.isEnabled("#delivery-prepare"));
  assert.equal(await page.getAttribute("#tab-dossier", "class"), "tab-panel active");
  await page.click("#back-to-inbox");
  await page.locator(".inbox-action").first().click();
  await page.waitForSelector(".recorded-decision");
  await page.click('[data-tab="dossier"]');
  await page.waitForSelector("#delivery-snapshot");
  console.log("Unavailable and partial case, direct delivery from ready inbox row passed");
}

const progress = '[data-step="downloadStarted"]';
const lastReview = model => model.requests.filter(r => r.pathname.endsWith("/review")).at(-1);

async function setting(page, model, id, value) {
  const previous = lastReview(model);
  if (typeof value === "boolean") await page.locator("#" + id).setChecked(value);
  else await page.selectOption("#" + id, value);
  await page.waitForSelector("#delivery-snapshot");
  const request = lastReview(model);
  assert.notEqual(previous, request, "Review did not refresh for " + id);
  return request.query;
}

async function approve(page, model) {
  const expected = await page.textContent("#delivery-snapshot .recorded-digest");
  await page.click("#delivery-approve");
  await page.waitForSelector("#delivery-snapshot .ready");
  assert.equal(model.approval.expected_snapshot_fingerprint, expected);
  assert.ok((await page.textContent("#delivery-snapshot")).includes(stamp));
}

async function prepare(page, model) {
  const expected = await page.textContent("#delivery-snapshot .recorded-digest");
  await page.click("#delivery-prepare");
  await page.getByText(/Package prepared\./).waitFor();
  assert.equal(model.preparation.expected_snapshot_fingerprint, expected);
  assert.equal(await page.locator("#delivery-files li").count(), model.prepared.files.length + (model.prepared.receipt_issued ? 2 : 0));
  for (const file of model.prepared.files) {
    const inventory = await page.textContent("#delivery-files");
    assert.ok(inventory.includes(file.filename) && inventory.includes(file.sha256) && inventory.includes(file.bytes + " bytes"));
  }
  const exact = Buffer.from(model.prepared.files[0].data_base64, "base64").toString("utf8");
  assert.equal(await page.textContent("#dossier-text"), exact);
  assert.match(await page.textContent("#dossier-rendered"), /Prepared report — Harbor offices/);
  assert.match(await page.textContent("#preview-source"), /Prepared file/);
}

async function delivery(page, model) {
  assert.deepEqual(lastReview(model).query, { audience: "client_redacted", report_redact_pii: "true",
    include_archive: "false", archive_redact_pii: "true", keep_stripped_media: "false" });
  assert.match(await page.textContent("#delivery-snapshot"), /Review report.*Excluded.*Both records/s);
  assert.equal(await page.isChecked("#delivery-include-archive"), false);
  assert.ok(await page.isDisabled("#delivery-media-policy"));
  assert.ok(await page.isDisabled("#delivery-archive-redact-pii"));
  assert.equal(await page.inputValue("#delivery-media-policy"), "omitted");
  assert.ok(await page.isChecked("#report-redact-pii"));
  assert.ok(await page.isDisabled("#delivery-prepare"));
  const desktop = await measure(page, () => {
    const settings = document.querySelector(".delivery-grid");
    const rects = [...settings.children].map(el => el.getBoundingClientRect());
    return { width: settings.clientWidth, columns: rects[0].top === rects[1].top,
      shortTargets: [...document.querySelectorAll("#tab-dossier :is(select,button,.dl-link,label:has(input))")]
        .filter(el => el.offsetHeight && el.offsetHeight < 44).map(el => el.id || el.textContent) };
  });
  assert.ok(desktop.width <= 1160 && desktop.columns);
  assert.deepEqual(desktop.shortTargets, []);
  await capture(page, "delivery_960x720", 960, 720, "header");
  for (const width of [980, 981]) {
    await page.setViewportSize({ width, height: 760 });
    const cards = await page.locator(".delivery-grid > section").all();
    assert.equal((await cards[0].boundingBox()).y === (await cards[1].boundingBox()).y, width > 980);
  }
  await setting(page, model, "delivery-allow-draft", true);
  assert.ok(await page.isDisabled("#delivery-sign"));
  await prepare(page, model);
  assert.deepEqual(model.preparation, { expected_revision: model.decisionsRevision, ...selection, expected_snapshot_fingerprint: model.prepared.snapshot.snapshot_fingerprint,
    fmt: "md", allow_draft: true, sign: false });
  assert.match(await page.textContent("#package-summary"), /Unsigned draft.*No receipt issued/);
  assert.match(await page.textContent("#dossier-text"), /Contact withheld.*Disputed addresses excluded/s);
  await setting(page, model, "delivery-allow-draft", false);
  assert.ok(await page.isHidden("#delivery-package"));

  const held = holdRequest(model, "review");
  await page.uncheck("#report-redact-pii");
  await held.started;
  const before = await measure(page, () => ({ count: window.reviewAborts }));
  const query = await setting(page, model, "delivery-audience", "internal_review");
  assert.equal(query.report_redact_pii, "false");
  assert.equal(query.audience, "internal_review");
  held.release();
  assert.ok(await measure(page, () => window.reviewAborts) > before.count);
  await page.locator("#dossier-rendered").getByText("Morgan Lee").waitFor();
  assert.doesNotMatch(await page.textContent("#delivery-snapshot"), /Obsolete/);
  assert.equal((await setting(page, model, "delivery-include-archive", true)).include_archive, "true");
  assert.ok(await page.isChecked("#delivery-archive-redact-pii"));
  assert.ok(await page.isDisabled('#delivery-media-policy option[value="original"]'));
  assert.equal((await setting(page, model, "delivery-media-policy", "stripped")).keep_stripped_media, "true");
  const original = await setting(page, model, "delivery-archive-redact-pii", false);
  assert.equal(original.archive_redact_pii, "false");
  assert.equal(original.keep_stripped_media, "false");
  assert.equal(await page.inputValue("#delivery-media-policy"), "original");
  assert.ok(await page.isDisabled("#delivery-media-policy"));
  await setting(page, model, "report-redact-pii", true);
  assert.equal(await page.isChecked("#delivery-archive-redact-pii"), false);
  await setting(page, model, "delivery-include-archive", false);
  assert.equal(await page.inputValue("#delivery-media-policy"), "omitted");
  await setting(page, model, "delivery-include-archive", true);
  await setting(page, model, "delivery-media-policy", "stripped");
  await capture(page, "delivery_768", 768, 900, "header");
  await page.setViewportSize({ width: 1280, height: 800 });

  model.conflict = true;
  await page.click("#delivery-approve");
  await page.locator("#delivery-status").getByText(/409.*Open conflicts/).waitFor();
  await page.waitForSelector("#delivery-snapshot");
  model.conflict = false;
  await approve(page, model);
  const profile = { ...defaults, include_archive: true, keep_stripped_media: true };
  assert.deepEqual(model.approval, { expected_revision: model.decisionsRevision - 1, audience: "internal_review", redaction_profile: profile,
    expected_snapshot_fingerprint: model.approved });
  model.stale = true;
  await page.click("#delivery-prepare");
  await page.getByText(/Review changes \(409\).*fingerprint mismatch/).waitFor();
  await page.waitForSelector("#delivery-snapshot .review");
  assert.match(await page.textContent("#delivery-snapshot"), /Review changes.*Claim revision changed.*Report selection changed/s);
  assert.ok(await page.isDisabled("#delivery-prepare"));
  model.stale = false;
  await approve(page, model);
  await prepare(page, model);
  assert.match(await page.textContent("#package-summary"), /Unsigned package/);
  assert.deepEqual(model.preparation, { expected_revision: model.decisionsRevision, ...profile, audience: "internal_review", fmt: "md",
    expected_snapshot_fingerprint: model.approved, sign: false, allow_draft: false });

  for (const [format, error] of [["pdf", /License required \(402\)/], ["docx", /EE unavailable \(501\)/]]) {
    await setting(page, model, "delivery-format", format);
    await page.click("#delivery-prepare");
    await page.locator("#delivery-status").getByText(error).waitFor();
    assert.ok(await page.isHidden("#delivery-package"));
    assert.equal(await page.textContent("#dossier-text"), "");
    assert.ok(await page.isDisabled("#dossier-print-btn"));
  }
  for (const fmt of ["json", "html"]) {
    await setting(page, model, "delivery-format", fmt);
    await page.waitForFunction(f => document.querySelector("#dossier-text").textContent === f,
      reportText(fmt, true, true, false));
    await prepare(page, model);
    assert.equal(await page.textContent("#dossier-text"), reportText(fmt, true, true, true));
    assert.doesNotMatch(await page.textContent("#dossier-rendered"), /88 Harbor Road|Morgan Lee/);
    assert.equal(await page.locator("#dossier-rendered :is(script,img)").count(), 0);
    if (fmt === "html") assert.equal(await page.textContent("#dossier-rendered h1"), "Prepared report — Harbor offices");
  }
  const latePreview = holdRequest(model, "report");
  await setting(page, model, "delivery-sign", true);
  await latePreview.started;
  assert.match(await page.textContent("#delivery-signer-status"), /AI_OSINT_HUB_SIGNING_KEY_PATH/);
  assert.ok(await page.isDisabled("#delivery-allow-draft"));
  model.noKey = true;
  await page.click("#delivery-prepare");
  await page.getByText(/KEY_PATH is not configured/).waitFor();
  model.noKey = false;
  await prepare(page, model);
  const response = page.waitForResponse(r => new URL(r.url()).pathname.endsWith("/report"));
  latePreview.release();
  await (await response).finished();
  assert.ok(model.preparation.sign && !model.preparation.allow_draft);
  assert.match(await page.textContent("#package-summary"), /Signed package.*ed25519.*signer_unconfirmed/);
  assert.equal(await page.locator("#delivery-files li").count(), 4);
  await capture(page, "delivery_signed_1280", 1280, 800, "#delivery-package");
  assert.equal(await page.textContent("#dossier-text"), reportText("html", true, true, true));
  console.log("Profiles, stale changes, EE refusals, draft, approval, signing and exact MD / JSON / HTML previews passed");
}

function expectedFiles(prepared) {
  const files = prepared.files.map(({ filename, data_base64 }) => ({ filename, data_base64 }));
  files.push({ filename: prepared.receipt_filename, data_base64: Buffer.from(prepared.receipt_json).toString("base64") },
    { filename: prepared.signature_filename, data_base64: Buffer.from(prepared.signature_b64 + "\n").toString("base64") });
  return files;
}

async function downloads(page, model) {
  assert.match(await page.textContent(progress), /\[ \]/);
  model.interrupt = true;
  await page.click("#download-md");
  await page.locator("#direct-download-status").getByText(/Download interrupted/).waitFor();
  assert.match(await page.textContent(progress), /\[ \]/);
  model.interrupt = false;
  await page.waitForFunction(() => {
    function cancel(event) {
      if (!event.target.matches('a[download][href^="blob:"]')) return;
      event.preventDefault();
      document.removeEventListener("click", cancel);
    }
    document.addEventListener("click", cancel);
    return true;
  });
  await page.getByRole("button", { name: "Download report" }).click();
  await page.getByText(/Download interrupted.*cancelled/).waitFor();
  assert.match(await page.textContent(progress), /\[ \]/);
  for (const [index, file] of expectedFiles(model.prepared).entries()) {
    const [download] = await Promise.all([page.waitForEvent("download"), page.locator("#delivery-files button").nth(index).click()]);
    assert.equal(download.suggestedFilename(), file.filename);
    assert.equal(await download.failure(), null);
    assert.deepEqual(fs.readFileSync(await download.path()), Buffer.from(file.data_base64, "base64"));
  }
  assert.match(await page.textContent(progress), /\[x\]/);
  assert.match(await page.textContent("#delivery-package"), /never proves recipient verification/);
  assert.ok(await page.isHidden("#verify-results"));
  console.log("Interrupted fetch, cancelled Blob and all four downloaded files passed byte comparison");
}

async function verificationPanel(page, model) {
  await page.click("#jump-verify");
  assert.ok(await page.locator("#verify-files-input").getAttribute("multiple") !== null);
  await page.fill("#verify-trusted-pubkey", publicKey);
  await page.fill("#verify-roe-pubkey", roeKey);
  model.verification.report_result.filename = model.prepared.files[0].filename;
  model.verification.archive_result.filename = model.prepared.files[1].filename;
  await page.click("#verify-last");
  await page.waitForSelector("#verify-overall-status");
  assert.equal(await page.textContent("#verify-overall-status"), "valid_trusted");
  assert.deepEqual(model.verified, { files: expectedFiles(model.prepared), trusted_pubkey: publicKey, roe_trusted_pubkeys: roeKey });
  assert.match(await page.textContent("#verify-results"), /in memory.*Saved copies must be checked separately/);
  assert.match(await page.textContent("#verify-report-result"), /Byte count matchesYes.*SHA-256 matchesYes/);
  assert.match(await page.textContent("#verify-archive-result"), /Bundle verificationverified_trusted.*Audit events0.*presentNo/);
  assert.match(await page.textContent(".verify-notices"), /No audit events supplied.*Authorization document absent.*Original unredacted evidence is unavailable/s);
  assert.ok((await page.textContent(".verify-notices")).includes(limit));
  await capture(page, "verify_390", 390, 844, "#verify-results");
  await capture(page, "reflow_320", 320, 640, "header");
  await page.setViewportSize({ width: 1280, height: 800 });

  await page.fill("#verify-trusted-pubkey", "");
  await page.fill("#verify-roe-pubkey", "");
  assert.ok(await page.isHidden("#verify-results"));
  const upload = (name, data) => ({ name, mimeType: "application/octet-stream", buffer: Buffer.from(data) });
  const report = upload("brief.html", "<p>Brief</p>\n");
  const archive = upload("proof.osintcase.zip", [0, 128, 255]);
  const receipt = upload("brief.receipt.json", "{}\n");
  const signature = upload("brief.receipt.sig", "synthetic\n");
  async function check(status, inputs, ext) {
    model.verification = verification(status, ext);
    await page.setInputFiles("#verify-files-input", inputs);
    await page.click("#verify-package");
    await page.waitForSelector("#verify-overall-status");
    assert.equal(await page.textContent("#verify-overall-status"), status);
    assert.equal(await page.textContent("#verify-report-result .review-badge"), model.verification.report_result.status);
    assert.equal(await page.textContent("#verify-archive-result .review-badge"), model.verification.archive_result.status);
    assert.deepEqual(model.verified.files, inputs.map(file => ({ filename: file.name, data_base64: file.buffer.toString("base64") })));
    assert.ok((await page.textContent("#verify-results")).includes(limit));
  }
  const all = [report, archive, receipt, signature];
  await check("signer_unconfirmed", all);
  assert.equal(model.verified.trusted_pubkey, undefined);
  assert.equal(model.verified.roe_trusted_pubkeys, undefined);
  await page.setInputFiles("#verify-trusted-pubkey-file", upload("trusted.pub", publicKey + "\n"));
  await page.waitForFunction(key => document.querySelector("#verify-trusted-pubkey").value === key, publicKey);
  await check("valid_trusted", all);
  assert.equal(model.verified.trusted_pubkey, publicKey);
  await check("invalid_signature", [report, archive, receipt]);
  assert.match(await page.textContent("#verify-results"), /Receipt rejected/);
  await check("missing_file", [archive, receipt, signature]);
  assert.match(await page.textContent("#verify-results"), /Missing filesbrief\.html/);
  for (const ext of ["html", "docx"]) {
    await check("changed_file", [upload("brief." + ext, "edited"), archive, receipt, signature], ext);
    assert.ok((await page.textContent("#verify-results")).includes("Changed filesbrief." + ext));
    assert.match(await page.textContent("#verify-report-result"), /Byte count matchesNo.*SHA-256 matchesNo.*Report bytes changed/s);
    assert.match(await page.textContent(".verify-notices"), /HTML and DOCX.*lose receipt coverage.*fresh approval and attestation/);
  }
  await check("unexpected_extra_file", [...all, upload("notes.txt", "extra")]);
  assert.match(await page.textContent("#verify-results"), /Extra filesnotes\.txt/);
  await check("unsupported_version", all);
  await check("invalid", all);
  await check("missing_receipt", [report, archive]);
  assert.match(await page.textContent("#verify-archive-result"), /valid_trusted.*Audit events3.*presentYes/s);
  assert.match(await page.textContent("#verify-report-result"), /unreceipted.*never transfers/s);
  assert.doesNotMatch(await page.textContent("#verify-report-result"), /valid_trusted/);
  assert.doesNotMatch(await page.textContent(".verify-notices"), /No audit events supplied|Authorization document absent/);
  console.log("All overall results, independent report / archive trust, audit, RoE and evidence disclosures passed");
}

async function printAndLock(page, model) {
  await setting(page, model, "delivery-format", "md");
  await prepare(page, model);
  await page.selectOption("#theme-select", "midnight-slate");
  await capture(page, "delivery_dark_1440", 1440, 900, "#delivery-heading");
  await page.click("#dossier-mode-raw");
  await page.click("#dossier-print-btn");
  assert.equal(await page.getAttribute("body", "data-printed"), "1");
  const before = model.requests.length;
  await page.keyboard.press("Control+k");
  await page.fill("#cmd-palette-input", "Print / Save Dossier PDF");
  await page.keyboard.press("Enter");
  assert.equal(await page.getAttribute("body", "data-printed"), "2");
  assert.equal(model.requests.length, before, "Printing must preserve the prepared report");
  assert.match(await page.textContent("#dossier-text"), /Prepared report/);
  for (const theme of ["midnight-slate", "gruvbox-dark"]) {
    await page.selectOption("#theme-select", theme);
    await page.emulateMedia({ media: "print" });
    const print = await measure(page, () => {
      const styles = selector => getComputedStyle(document.querySelector(selector));
      const hidden = "header,.workspace-bar,.workspace-context,.intake-panel,.inspector-panel,.tabs,.dl-row," +
        ".delivery-controls,.verify-panel,button,select,input,#dossier-text";
      return {
        colors: ["body", "#dossier-rendered", "#dossier-rendered h1", "#dossier-rendered th"]
          .map(selector => [styles(selector).backgroundColor, styles(selector).color]),
        visibleControls: [...document.querySelectorAll(hidden)].filter(el => el.getClientRects().length).map(el => el.id),
        rendered: styles("#dossier-rendered").display, heading: styles("#dossier-rendered h1").breakAfter,
        table: styles("#dossier-rendered table").breakInside
      };
    });
    for (const pair of print.colors) assert.deepEqual(pair, ["rgb(255, 255, 255)", "rgb(23, 39, 41)"]);
    assert.deepEqual(print.visibleControls, []);
    assert.equal(print.rendered, "block");
    assert.equal(print.heading, "avoid");
    assert.equal(print.table, "avoid");
    await page.emulateMedia({ media: "screen" });
    assert.equal(await page.getAttribute("html", "data-theme"), theme);
  }
  model.verification = verification("valid_trusted", "md");
  await page.fill("#verify-roe-pubkey", roeKey);
  await page.click("#verify-last");
  await page.waitForSelector("#verify-overall-status");
  model.lock = true;
  await page.click("#verify-last");
  await page.waitForSelector("#auth-locked-banner");
  await page.waitForSelector("#auth-token-modal");
  assert.ok(await page.isHidden("#workspace-view"));
  for (const id of ["inbox-rows", "review-conflicts", "ledger-rows", "delivery-files", "delivery-snapshot",
    "package-summary", "preview-source", "verify-results", "case-breadcrumb", "inspector-claims"]) {
    assert.equal(await page.textContent("#" + id), "", id);
  }
  for (const id of ["verify-files-input", "verify-trusted-pubkey-file", "verify-trusted-pubkey", "verify-roe-pubkey"]) {
    assert.equal(await page.inputValue("#" + id), "");
  }
  assert.doesNotMatch(await page.textContent("#workspace-view"), /Harbor offices|ed25519:0123456789abcdef|case-001/);
  assert.ok(await page.isChecked("#report-redact-pii"));
  assert.ok(await page.isDisabled("#verify-last"));
  for (const format of ["md", "html", "json"]) {
    assert.equal(await page.getAttribute("#download-" + format, "href"), "#");
    assert.equal(await page.getAttribute("#download-" + format, "download"), "");
  }
  console.log("Both dark themes print white with dark ink. Locked 401 cleared case, files, results and keys");
}

async function zoomReflow(browser) {
  // A 640px-wide screen at 200% has 320 CSS pixels. Exercise larger text independently too.
  const page = await browser.newPage({ viewport: { width: 320, height: 640 }, deviceScaleFactor: 2 });
  page.setDefaultTimeout(6000);
  const model = await fixtures(page);
  model.count = 3;
  await page.goto(origin);
  await page.waitForSelector("#inbox-table");
  await checkReflow(page);
  await page.locator(".inbox-action").first().click();
  await page.waitForSelector(".conflict-card");
  await checkReflow(page);
  await page.click('[data-tab="dossier"]');
  await page.waitForSelector("#delivery-snapshot");
  assert.match(await page.textContent("#delivery-snapshot"), /Needs review/);
  assert.ok(await page.isDisabled("#delivery-approve"));
  await checkReflow(page);
  await page.addStyleTag({ content: "html { font-size: 200% }" });
  const zoom = await measure(page, () => ({ ratio: devicePixelRatio, size: getComputedStyle(document.documentElement).fontSize }));
  assert.deepEqual(zoom, { ratio: 2, size: "32px" });
  await checkReflow(page);
  assert.deepEqual(model.failures, []);
  await page.close();
  console.log("320px inbox, review and delivery reflow at 2x scale and enlarged text passed");
}

async function main() {
  const browser = await chromium.launch({ channel: "chrome" }).catch(error => {
    if (!/not found|doesn't exist/i.test(error.message)) throw error;
    return chromium.launch();
  });
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
    page.setDefaultTimeout(6000);
    const model = await fixtures(page);
    await inbox(page, model);
    await themes(page);
    await review(page, model);
    await checkCaseAndReadyRow(page, model);
    await delivery(page, model);
    await downloads(page, model);
    await verificationPanel(page, model);
    await printAndLock(page, model);
    await zoomReflow(browser);
    assert.deepEqual(model.failures, []);
    console.log("Offline mission checks passed. Screenshots in", shots);
  } finally {
    await browser.close();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
