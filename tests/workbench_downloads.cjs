// Offline browser regression. Run with Playwright available on NODE_PATH.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const { chromium } = require("playwright");
const read = name => fs.readFileSync(__dirname + "/../hub/static/workbench/" + name, "utf8");
const js = read("app.js").replace(/\}\)\(\);\s*$/, "window.sample = {state, activateTab, updateDownloads, lockWorkbenchSession};})();");
const html = read("index.html").replace("/* __WORKBENCH_JS__ */", () => js)
  .replace("/* __WORKBENCH_CSS__ */", () => read("styles.css"));

(async () => {
  const browser = await chromium.launch({channel: "chrome"});
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(3000);
    const requests = [];
    let status = 200;
    await page.route("**/*", route => {
      const url = new URL(route.request().url());
      if (url.pathname === "/") return route.fulfill({contentType: "text/html", body: html});
      if (/\/(report|bundle)$/.test(url.pathname)) {
        requests.push(url);
        return route.fulfill({status, body: url.searchParams.get("redact_pii") === "true" ? "Filtered" : "Original"});
      }
      return route.fulfill({json: {status: "ok", investigations: [], tools: [], providers: []}});
    });
    await page.goto("http://fixture.invalid/");
    await page.evaluate(() => {
      sample.state.targetId = "sample";
      sample.updateDownloads();
      sample.activateTab("dossier");
    });
    const report = page.locator("#report-redact-pii");
    assert.equal(await report.count(), 1);
    await page.waitForFunction(() => document.querySelector("#dossier-text").textContent === "Filtered");
    const progress = () => page.locator('[data-step="downloadStarted"]').textContent();
    const initial = await progress();
    assert.match(initial, /\[ \]/);
    await report.uncheck();
    await page.waitForFunction(() => document.querySelector("#dossier-text").textContent === "Original");
    for (const fmt of ["md", "json", "html"]) {
      assert.match(await page.getAttribute("#download-" + fmt, "href"), /redact_pii=false/);
    }
    let accept = false;
    const prompts = [];
    page.on("dialog", dialog => {
      prompts.push(dialog.message());
      return accept ? dialog.accept() : dialog.dismiss();
    });
    const before = requests.length;
    await page.click("#dossier-export-bundle");
    assert.match(prompts.at(-1), /unsigned.*\n.*Media omitted/);
    assert.equal(requests.length, before);
    assert.equal(await progress(), initial);
    accept = true;
    status = 500;
    await Promise.all([page.waitForResponse(r => r.status() === 500), page.click("#download-md")]);
    assert.equal(await progress(), initial);
    status = 200;
    for (const keep of [false, true]) {
      await page.evaluate(keep => { document.querySelector("#export-keep-stripped-media").checked = keep; }, keep);
      await Promise.all([page.waitForEvent("download"), page.click("#dossier-export-bundle")]);
      assert.equal(requests.at(-1).searchParams.get("redact_pii"), "true");
      assert.equal(requests.at(-1).searchParams.get("keep_stripped_media"), String(keep));
      assert.match(prompts.at(-1), keep ? /Stripped media included/ : /Media omitted/);
    }
    assert.match(await progress(), /\[x\]/);
    await page.evaluate(() => { document.querySelector("#export-redact-pii").checked = false; });
    await Promise.all([page.waitForEvent("download"), page.click("#dossier-export-bundle")]);
    assert.match(prompts.at(-1), /Original media/);
    assert.equal(requests.at(-1).searchParams.get("redact_pii"), "false");
    await page.check("#report-redact-pii");
    await Promise.all([page.waitForEvent("download"), page.click("#download-html")]);
    assert.equal(requests.at(-1).searchParams.get("redact_pii"), "true");
    await page.evaluate(() => sample.lockWorkbenchSession());
    assert.equal(await page.isChecked("#export-redact-pii"), true);
    assert.equal(await page.getAttribute("#download-html", "href"), "#");
    console.log("Offline download checks passed");
  } finally { await browser.close(); }
})().catch(err => {console.error(err); process.exitCode = 1;});
