import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFile, mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const root = fileURLToPath(new URL("../", import.meta.url));
const original = await readFile(join(root, "index.html"), "utf8");
const exposed = ["state", "els", "buildSafeTextLayer", "hasTextLayer", "updateTextOverlayForPage", "finalizeSelection", "getMaterialUrl", "needsMaterialSandbox", "createMaterialGroupItem", "openMaterial", "closeMaterialDialog", "returnToBookSelection", "selectBook", "resetFolderSelection", "resolveStructuredMaterialCandidates", "loadBooksFromSelection"];
const html = original.replace("  function initApp() {", `  globalThis.audit = { ${exposed.join(", ")} };\n  function initApp() {`);
const worker = await readFile(join(root, "service-worker.js"), "utf8");
const handlers = {};
const deleted = [];
vm.runInNewContext(worker, {
  self: { addEventListener(type, handler) { handlers[type] = handler; }, clients: { claim() {} } },
  caches: { keys: async () => ["buecher-v7", "buecher-v8", "other-app-offline"], delete: async (key) => { deleted.push(key); return true; } },
});
let activation;
handlers.activate({ waitUntil(promise) { activation = promise; } });
await activation;
assert.deepEqual(deleted, ["buecher-v7"]);
console.log("PASS: activation preserves current and unrelated caches");

const requests = [];
const assets = new Map([
  ["/index.html", ["text/html", html]],
  ["/service-worker.js", ["application/javascript", worker]],
  ["/manifest.webmanifest", ["application/manifest+json", await readFile(join(root, "manifest.webmanifest"))]],
]);
for (const name of ["icon-32x32.png", "icon-192x192.png", "icon-512x512.png"]) {
  assets.set(`/${name}`, ["image/png", await readFile(join(root, name))]);
}
const server = createServer((request, response) => {
  requests.push(request.url);
  const asset = assets.get(request.url.split("?")[0]);
  response.writeHead(asset ? 200 : 404, { "Content-Type": asset ? asset[0] : "text/plain" });
  response.end(asset ? asset[1] : "Not found");
});
const profile = await mkdtemp(join(tmpdir(), "buecher-security-"));
let browser;
let socket;
try {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  const executable = process.env.BROWSER_PATH || "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge";
  browser = spawn(executable, ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
  const endpoint = await new Promise((resolve, reject) => {
    let output = "";
    const timeout = setTimeout(() => reject(new Error(`Browser did not start: ${output.slice(-1500)}`)), 15000);
    browser.on("error", (error) => { clearTimeout(timeout); reject(error); });
    browser.stderr.on("data", (data) => {
      output += data.toString();
      const match = output.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (match) {
        clearTimeout(timeout);
        resolve(match[1]);
      }
    });
  });
  const debugOrigin = endpoint.replace(/^ws:/, "http:").split("/devtools/")[0];
  const targets = await (await fetch(`${debugOrigin}/json/list`)).json();
  socket = new WebSocket(targets.find((target) => target.type === "page").webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { socket.addEventListener("open", resolve, { once: true }); socket.addEventListener("error", reject, { once: true }); });
  let sequence = 0;
  const pending = new Map();
  socket.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    const task = pending.get(message.id);
    if (!task) return;
    pending.delete(message.id);
    clearTimeout(task.timeout);
    if (message.error) task.reject(new Error(JSON.stringify(message.error)));
    else task.resolve(message.result);
  });
  function cdp(method, params = {}) {
    const id = ++sequence;
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => { pending.delete(id); reject(new Error(`Timed out: ${method}`)); }, 20000);
      pending.set(id, { resolve, reject, timeout });
      socket.send(JSON.stringify({ id, method, params }));
    });
  }
  async function evaluate(expression) {
    const result = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description || result.exceptionDetails.text);
    return result.result.value;
  }
  await cdp("Page.enable");
  await cdp("Page.navigate", { url: `${base}/index.html` });
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      if (await evaluate("!!(window.audit && audit.els.materialDialog && document.readyState === 'complete' && navigator.serviceWorker.controller)")) break;
    } catch (error) {
      if (!/navigated|context|closed/.test(error.message)) throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  await new Promise((resolve) => setTimeout(resolve, 300));
  const results = await evaluate(`(${browserChecks.toString()})()`);
  results.forEach((result) => console.log(`PASS: ${result}`));
  await cdp("Emulation.setDeviceMetricsOverride", { width: 390, height: 650, deviceScaleFactor: 1, mobile: false });
  await evaluate(`(${checkRasterMaterialPreviews.toString()})()`);
  console.log("PASS: structured solution previews, navigation, narrow layout, zoom, focus and URL cleanup");
  await evaluate(`(${checkImportedSolutionLinks.toString()})()`);
  console.log("PASS: solution links in imported books support different package names and links without a page");
  assert.equal(requests.some((request) => request.startsWith("/probe")), false, "Untrusted text HTML requested resources");
  console.log("PASS: malicious text layers made no resource requests");
} finally {
  socket?.close();
  if (browser && browser.exitCode === null) {
    browser.kill("SIGTERM");
    await Promise.race([once(browser, "exit"), new Promise((resolve) => setTimeout(resolve, 3000))]);
    if (browser.exitCode === null) browser.kill("SIGKILL");
  }
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
  await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
}

async function browserChecks() {
  const results = [];
  const check = (condition, message) => { if (!condition) throw new Error(message); };
  const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const { state, els } = audit;
  await delay(100);
  els.startScreen.hidden = true;
  const malicious = `<div class="textLayer" onclick="window.injected=true" style="background:url('/probe-root')">
    <div id="hostile" style="position:absolute;left:10px;top:20px;width:120px;height:20px;font-size:16px;transform:scaleX(1);background:url('/probe-style')" onmouseover="window.injected=true">Hello <span>world</span><br></div>
    <script>window.injected=true</script><img src="/probe-img" onerror="window.injected=true">
    <iframe src="/probe-frame"></iframe><link rel="stylesheet" href="/probe-css">
    <svg onload="window.injected=true"><image href="/probe-svg" /></svg>
    <object data="/probe-object"></object><style>@import '/probe-import';</style>
    <div style="position:fixed;left:var(--attack);transform:var(--attack)"></div>
  </div>`;
  const data = { html: malicious, width: 200, height: 100 };
  const safe = audit.buildSafeTextLayer(data);
  document.body.appendChild(safe);
  check(safe.textContent.trim() === "Hello world", "Text changed or active element content survived");
  check(!safe.querySelector("script,img,iframe,svg,object,style,link"), "Active elements survived");
  check(Array.from(safe.querySelectorAll("*")).every((node) => Array.from(node.attributes).every((attribute) => attribute.name === "style")), "Unsafe attributes survived");
  check(!safe.outerHTML.includes("url(") && !safe.outerHTML.includes("var(") && !safe.outerHTML.includes("fixed"), "Unsafe CSS survived");
  safe.remove();
  for (const width of [0, -1, Infinity, NaN, "Infinity"]) {
    check(audit.buildSafeTextLayer({ ...data, width }) === null, "Invalid dimensions accepted");
  }
  state.pageDataCache.set(1, data);
  check(await audit.hasTextLayer(1), "Valid text layer unavailable");
  const container = document.createElement("div");
  container.style.cssText = "position:fixed;left:0;top:0;width:400px;height:200px";
  const img = document.createElement("img");
  img.style.cssText = "width:400px;height:200px";
  img.dataset.page = "1";
  container.appendChild(img);
  document.body.appendChild(container);
  await audit.updateTextOverlayForPage(1, container, img);
  const overlay = container.querySelector(".text-overlay");
  const textNode = overlay.querySelector(".textLayer div");
  let box = textNode.getBoundingClientRect();
  check(Math.abs(box.left - 20) < 1 && Math.abs(box.top - 40) < 1 && Math.abs(box.width - 240) < 1, "Text geometry not preserved at 2x zoom");
  let copied = "";
  Object.defineProperty(navigator.clipboard, "writeText", { configurable: true, value: async (text) => { copied = text; } });
  audit.finalizeSelection({ container, overlay, rect: container.getBoundingClientRect(), startX: 15, startY: 35 }, 265, 85);
  await delay(20);
  check(copied === "Hello world", `Text selection failed: ${copied}`);
  img.style.width = "200px";
  img.style.height = "100px";
  await audit.updateTextOverlayForPage(1, container, img);
  box = container.querySelector(".textLayer div").getBoundingClientRect();
  check(Math.abs(box.left - 10) < 1 && Math.abs(box.top - 20) < 1, "Text geometry not preserved at 1x zoom");
  await delay(100);
  check(!window.injected, "Text HTML executed JavaScript");
  container.remove();
  results.push("text sanitization, finite dimensions, layout at two zoom levels and copying");

  for (const url of ["javascript:alert(1)", "java\nscript:alert(1)", "data:text/html,<script>alert(1)</script>", "blob:" + location.origin + "/forged", "file:///etc/passwd"]) {
    check(audit.getMaterialUrl({ url }) === "", `Unsafe URL allowed: ${url}`);
  }
  const external = { url: "https://example.com/lesson", name: "Website" };
  check(audit.getMaterialUrl(external) === external.url && !audit.needsMaterialSandbox(external, external.url), "External HTTPS link regressed");
  const local = { url: location.origin + "/lesson.html" };
  check(audit.needsMaterialSandbox(local, audit.getMaterialUrl(local)), "Same-origin HTML not isolated");
  const materialScript = `
    const blocked = {};
    for (const [key, action] of Object.entries({ parent: () => parent.document.body, storage: () => localStorage.getItem('secret'), indexedDB: () => indexedDB.open('lehrbuecher-viewer') })) {
      try { action(); blocked[key] = false; } catch { blocked[key] = true; }
    }
    try { blocked.popup = window.open('about:blank') === null; } catch { blocked.popup = true; }
    try { top.location.href = '/probe-navigation'; blocked.navigation = false; } catch { blocked.navigation = true; }
    parent.postMessage({ auditSandbox: true, blocked }, '*');
  `;
  const file = new File([`<html><body><script>${materialScript}</script></body></html>`], "exercise.html", { type: "text/html" });
  state.basePath = "sample";
  state.fileMap.set("sample/media/exercise.html", file);
  const entry = { file: "exercise.html", name: "Exercise", extension: "text/html" };
  const material = audit.createMaterialGroupItem({ title: "Exercise", entries: [entry] });
  document.body.appendChild(material);
  const button = material.querySelector("button.material-format");
  check(button && !material.querySelector("a[href]"), "Sandbox material exposes a direct link");
  const receive = () => new Promise((resolve, reject) => {
    const timer = setTimeout(() => { window.removeEventListener("message", handler); reject(new Error("No sandbox response")); }, 3000);
    const handler = (event) => {
      if (!event.data?.auditSandbox || event.source !== state.materialFrame?.contentWindow) return;
      clearTimeout(timer);
      window.removeEventListener("message", handler);
      resolve({ ...event.data, origin: event.origin });
    };
    window.addEventListener("message", handler);
  });
  button.focus();
  let response = receive();
  button.click();
  const report = await response;
  check(els.materialPagination.hidden, "Pagination appeared on unrelated material");
  check(report.origin === "null", "Sandbox retained viewer origin");
  check(Object.values(report.blocked).every(Boolean), `Sandbox isolation failed: ${JSON.stringify(report)}`);
  check(state.materialFrame.getAttribute("sandbox") === "allow-scripts", "Unexpected sandbox permissions");
  const oldUrl = state.materialObjectUrl;
  const oldPage = state.currentPage;
  document.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
  check(state.currentPage === oldPage, "Viewer navigated behind dialog");
  els.materialClose.click();
  check(!els.materialDialog.open && !state.materialFrame && !els.materialDialog.querySelector("iframe"), "Frame survived close");
  check(document.activeElement === button, "Focus not restored");
  let revoked = false;
  try { await fetch(oldUrl); } catch { revoked = true; }
  check(revoked, "Temporary material URL was not revoked");
  for (const key of ["Enter", " "]) {
    response = receive();
    material.focus();
    material.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
    await response;
    els.materialDialog.dispatchEvent(new Event("cancel", { cancelable: true }));
    check(!els.materialDialog.open, "Cancel did not close dialog");
  }
  response = receive();
  material.click();
  await response;
  audit.returnToBookSelection();
  check(!els.materialDialog.open && !state.materialFrame, "Returning to books retained material");
  results.push("sandbox scripts run while parent, storage, popups and top navigation are blocked");
  results.push("format button, card click, Enter, Space, close, cancel, focus and URL cleanup");

  const pdf = new File(["%PDF-1.4"], "worksheet.pdf", { type: "application/pdf" });
  state.fileMap.set("sample/media/worksheet.pdf", pdf);
  const pdfEntry = { file: "worksheet.pdf", name: "Worksheet", extension: "PDF", page: 3 };
  const pdfUrl = audit.getMaterialUrl(pdfEntry);
  check(pdfUrl.endsWith("#page=3") && !audit.needsMaterialSandbox(pdfEntry, pdfUrl), "PDF handling regressed");
  const pdfItem = audit.createMaterialGroupItem({ title: "Worksheet", entries: [pdfEntry] });
  check(pdfItem.querySelector("a[target='_blank']"), "PDF link regressed");
  for (const [name, type] of [["worksheet.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"], ["archive.zip", "application/zip"]]) {
    state.fileMap.set(`sample/media/${name}`, new File(["probe"], name, { type }));
    const candidate = { file: name };
    check(!audit.needsMaterialSandbox(candidate, audit.getMaterialUrl(candidate)), `Office/archive material handling regressed: ${name}`);
  }
  for (const [name, type] of [["hidden.pdf", "text/html"], ["vector.svg", "image/svg+xml"], ["page.xhtml", "application/xhtml+xml"]]) {
    state.fileMap.set(`sample/media/${name}`, new File(["probe"], name, { type }));
    const candidate = { file: name };
    check(audit.needsMaterialSandbox(candidate, audit.getMaterialUrl(candidate)), `Active file type not isolated: ${name}`);
  }
  let opened;
  const originalOpen = window.open;
  window.open = (...args) => { opened = args; };
  audit.openMaterial(external);
  check(opened[0] === external.url && opened[2] === "noopener", "External opening regressed");
  audit.openMaterial(pdfEntry);
  check(opened[0] === pdfUrl, "PDF opening regressed");
  window.open = originalOpen;
  els.startScreen.hidden = true;
  response = receive();
  audit.openMaterial(entry);
  await response;
  state.fileMap.set("sample/book.json", new File([JSON.stringify({ title: "Next book", pagesCount: 1 })], "book.json", { type: "application/json" }));
  await audit.selectBook({ basePath: "sample", format: "legacy" });
  check(!els.materialDialog.open && !state.materialFrame, "Selecting a book retained material");
  response = receive();
  audit.openMaterial(entry);
  await response;
  await audit.resetFolderSelection();
  check(!els.materialDialog.open && !state.materialFrame && !state.materialObjectUrl, "Reset retained material");
  material.remove();
  results.push("URL validation, MIME detection, PDF/external links, book switching and reset");
  return results;
}

async function checkRasterMaterialPreviews() {
  const { state, els } = audit;
  const check = (condition, message) => { if (!condition) throw new Error(message); };
  const waitFor = async (condition, message) => {
    const deadline = performance.now() + 3000;
    while (!condition()) {
      check(performance.now() < deadline, message);
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
  };
  state.basePath = "sample";
  state.bookFormat = "structured";
  els.startScreen.hidden = true;
  const canvas = document.createElement("canvas");
  canvas.width = 32;
  canvas.height = 24;
  const drawing = canvas.getContext("2d");
  drawing.fillRect(0, 0, canvas.width, canvas.height);
  const cases = [
    { suffix: "png", mime: "image/png", fileType: "image/png", extensionHint: "image/png" },
    { suffix: "jpg", mime: "image/jpeg", fileType: "text/html", extensionHint: "text/html" },
    { suffix: "webp", mime: "image/webp", fileType: "application/octet-stream", extensionHint: "image/svg+xml" },
    { suffix: "png", mime: "image/png", fileType: "", extensionHint: "" },
  ];
  for (const [page, { suffix, mime, fileType, extensionHint }] of cases.entries()) {
    const name = `Scale4.${suffix}`;
    const path = `content/media/loe/content/pages/page_${page}/${name}`;
    const bytes = await new Promise((resolve) => canvas.toBlob(resolve, mime));
    check(bytes?.type === mime, `Could not create ${mime} test fixture`);
    state.fileMap.set(`sample/${path}`, new File([bytes], name, { type: fileType }));
    const [entry] = audit.resolveStructuredMaterialCandidates([{
      rawRef: `content/media/loe/app.html?page=${page + 1}`,
      title: "Lösungen",
      extensionHint,
      pageContext: page,
    }]);
    check(entry?.path === path && entry.extension === extensionHint, `Solution did not resolve to ${path}`);
    const item = audit.createMaterialGroupItem({ title: "Lösungen", entries: [entry] });
    document.body.appendChild(item);
    const button = item.querySelector("button.material-format");
    check(button, `Missing dialog action for ${path}`);
    button.focus();
    button.click();
    check(els.materialDialog.open && state.materialFrame?.getAttribute("sandbox") === "allow-scripts", "Solution dialog did not open in sandbox");
    check(!els.materialPagination.hidden, "Pagination is hidden for a solution page");
    if (page === 0) {
      check(els.materialPrev.disabled && els.materialNext.disabled &&
        els.materialPageLabel.textContent === "Nur eine Lösungsseite verfügbar", "Single-page solution does not explain disabled arrows");
    }
    await waitFor(() => state.materialObjectUrl, `Missing preview document for ${path}`);
    const url = state.materialObjectUrl;
    const html = await (await fetch(url)).text();
    const preview = new DOMParser().parseFromString(html, "text/html");
    const image = preview.querySelector("img");
    check(image?.getAttribute("src")?.startsWith(`data:${mime};base64,`), `Preview did not embed ${mime}`);
    const decoded = new Image();
    decoded.src = image.src;
    await decoded.decode();
    check(decoded.naturalWidth === canvas.width && decoded.naturalHeight === canvas.height, `Preview image dimensions changed for ${path}`);
    await waitFor(() => state.materialZoomBridge, `Zoom bridge did not start for ${path}`);
    const zoomLabel = els.materialZoomLabel.textContent;
    els.materialZoomIn.click();
    await waitFor(() => els.materialZoomLabel.textContent !== zoomLabel, `Zoom did not change for ${path}`);
    els.materialClose.click();
    check(!els.materialDialog.open && !state.materialFrame && document.activeElement === button, "Solution dialog did not close and restore focus");
    const revoked = await fetch(url).then(() => false, () => true);
    check(revoked, "Solution preview URL was not revoked");
    item.remove();
  }

  const addPage = async (book, packageName, page, scale, width, fromSelection = false) => {
    canvas.width = width;
    drawing.fillRect(0, 0, canvas.width, canvas.height);
    const bytes = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
    const name = `Scale${scale}.png`;
    const path = `${book}/content/media/${packageName}/content/pages/page_${page}/${name}`;
    const file = new File([bytes], name, { type: "image/png" });
    if (fromSelection) {
      state.fileEntries.push({ path, lower: path.toLowerCase(), file });
    } else {
      state.fileMap.set(path, file);
      state.fileMapLower.set(path.toLowerCase(), path);
    }
  };
  await addPage("sample", "ah_loes", 10, 4, 110, true);
  await addPage("sample", "ah_loes", 2, 1, 102, true);
  await addPage("sample", "ah_loes", 0, 4, 100);
  await addPage("sample", "ah_loes", 10, 2, 210);
  await addPage("sample", "loe", 2, 4, 202);
  await addPage("sample", "loe", 1, 4, 201);
  await addPage("other-book", "ah_loes", 1, 4, 301, true);
  const candidate = (page) => ({
    rawRef: `content/media/ah_loes/app.html?page=${page}`,
    title: "Arbeitsheft Lösungen",
  });
  check(!audit.resolveStructuredMaterialCandidates([candidate(2)]).length, "Missing solution page resolved to another package or book");
  const [entry] = audit.resolveStructuredMaterialCandidates([candidate(3)]);
  check(entry?.path.endsWith("/page_2/Scale1.png"), "Linked solution selected a scale from another package");
  const item = audit.createMaterialGroupItem({ title: "Arbeitsheft Lösungen", entries: [entry] });
  document.body.appendChild(item);
  const button = item.querySelector("button.material-format");
  const bookPage = state.currentPage;
  button.click();
  const checkPage = async (number, width) => {
    check(els.materialDialog.open && els.materialPageLabel.textContent === `Seite ${number}`, `Wrong solution page label for ${number}`);
    await waitFor(() => state.materialObjectUrl && state.materialZoomBridge, `Missing preview for solution page ${number}`);
    const html = await (await fetch(state.materialObjectUrl)).text();
    const preview = new DOMParser().parseFromString(html, "text/html");
    const image = new Image();
    image.src = preview.querySelector("img").src;
    await image.decode();
    check(image.naturalWidth === width, `Wrong preview image for solution page ${number}`);
    return state.materialObjectUrl;
  };
  const initialUrl = await checkPage(3, 102);
  check(!els.materialPrev.disabled && !els.materialNext.disabled, "Middle page does not allow both directions");
  const dialogBounds = els.materialDialog.getBoundingClientRect();
  const paginationBounds = els.materialPagination.getBoundingClientRect();
  check(paginationBounds.left >= dialogBounds.left && paginationBounds.right <= dialogBounds.right &&
    paginationBounds.top >= els.materialStage.getBoundingClientRect().bottom &&
    paginationBounds.bottom <= dialogBounds.bottom, "Pagination does not fit below the preview on a narrow screen");
  els.materialZoomIn.click();
  await waitFor(() => els.materialZoomLabel.textContent !== "100%", "Initial solution page did not zoom");
  els.materialPrev.focus();
  els.materialPrev.click();
  await checkPage(1, 100);
  check(els.materialPrev.disabled && !els.materialNext.disabled && document.activeElement === els.materialNext, "First page limits or focus are wrong");
  check(els.materialZoomLabel.textContent === "100%", "Zoom did not reset after changing solution pages");
  check(await fetch(initialUrl).then(() => false, () => true), "Previous solution preview URL was not revoked");
  els.materialNext.click();
  els.materialNext.click();
  const finalUrl = await checkPage(11, 110);
  check(!els.materialPrev.disabled && els.materialNext.disabled && document.activeElement === els.materialPrev, "Last page limits or focus are wrong");
  check(els.materialStage.querySelectorAll("iframe").length === 1, "Rapid paging left an extra preview frame");
  els.materialClose.click();
  check(els.materialPagination.hidden && document.activeElement === button && state.currentPage === bookPage, "Closing solution paging did not restore the book");
  check(await fetch(finalUrl).then(() => false, () => true), "Final solution preview URL was not revoked");
  item.remove();
}

async function checkImportedSolutionLinks() {
  const { state, els } = audit;
  const waitFor = async (condition, message) => {
    const deadline = performance.now() + 3000;
    while (!condition()) {
      if (performance.now() >= deadline) throw new Error(message);
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
  };
  const canvas = document.createElement("canvas");
  canvas.width = 32;
  canvas.height = 24;
  const image = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
  const importFile = (path, content, type) => {
    const file = new File([content], path.split("/").pop(), { type });
    Object.defineProperty(file, "webkitRelativePath", { value: `Books/Example/${path}` });
    return file;
  };
  const materials = [
    { title: "Lösungen zum Kapitel", src: "content/media/answer-book/app.html" },
    { title: "Zusatzmaterial", src: "content/media/loesungen/app.html?page=2" },
  ].map(({ title, src }) => ({ content: { External: { title, files: [{ src, type: "tgd-epaper" }] } } }));
  await audit.loadBooksFromSelection([
    importFile("data.json", JSON.stringify({ pages: [{ materials }] }), "application/json"),
    importFile("content/pages/page_0/Scale4.png", image, "image/png"),
    ...["answer-book", "loesungen"].flatMap((pkg) => [0, 1].map((page) =>
      importFile(`content/media/${pkg}/content/pages/page_${page}/Scale4.png`, image, "image/png")
    )),
  ]);
  els.bookGrid.querySelector("button.book-card").click();
  await waitFor(() => state.book && state.bookFormat === "structured" &&
    document.querySelector('[data-tab="toc"].active'), "Imported book did not open");
  document.querySelector('[data-tab="material"]').click();
  await waitFor(() => els.panelMaterial.querySelectorAll("button.material-format").length === 2, "Imported solution links were not shown");

  const links = [...els.panelMaterial.querySelectorAll("button.material-format")];
  for (const [index, link] of links.entries()) {
    link.click();
    await waitFor(() => els.materialDialog.open && !els.materialPagination.hidden &&
      els.materialPageLabel.textContent === `Seite ${index + 1}` && state.materialZoomBridge,
      "Imported solution did not show pagination on the opening page");
    const direction = index === 0 ? els.materialNext : els.materialPrev;
    direction.click();
    await waitFor(() => els.materialPageLabel.textContent === `Seite ${2 - index}` &&
      state.materialZoomBridge, "Pagination did not change the imported solution page");
    els.materialClose.click();
  }
}
