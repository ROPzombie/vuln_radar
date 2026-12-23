// Open the UI's pages in a headless Chromium, signed in with the scan account, and record CSP
// violations, page errors, console errors and failed requests. Run by scripts/security-check.sh:
//   node scripts/csp-check.mjs <auth.json> <https://127.0.0.1:PORT> <chromium> [more paths...]
// Writes csp-findings.json next to auth.json; the last line of the output is a JSON summary.
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";

const [authPath, base, executablePath, ...extra] = process.argv.slice(2);
const auth = JSON.parse(fs.readFileSync(authPath, "utf8"));
const [cookieName, cookieValue] = auth.cookie.split("=");

const browser = await chromium.launch({ executablePath, headless: true, args: ["--no-sandbox"] });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
await context.addCookies([{ name: cookieName, value: cookieValue, url: base, secure: true, httpOnly: true, sameSite: "Strict" }]);
await context.addInitScript(() => {
  window.__csp = [];
  document.addEventListener("securitypolicyviolation", (e) => {
    window.__csp.push({ directive: e.violatedDirective, blocked: e.blockedURI, source: e.sourceFile, line: e.lineNumber });
  });
});
const page = await context.newPage();
const findings = [];
page.on("pageerror", (err) => findings.push({ kind: "pageerror", page: page.url(), text: String(err) }));
page.on("console", (msg) => {
  if (msg.type() === "error" || msg.type() === "warning") {
    findings.push({ kind: `console.${msg.type()}`, page: page.url(), text: msg.text().slice(0, 300) });
  }
});
page.on("requestfailed", (req) =>
  findings.push({ kind: "requestfailed", page: page.url(), text: `${req.method()} ${req.url()} ${req.failure()?.errorText ?? ""}` }),
);
page.on("response", (res) => {
  // Signed out, /api/session answers 401 by design; everything else is reported.
  if (res.status() >= 400 && res.url().startsWith(base) && !(res.status() === 401 && res.url().endsWith("/api/session"))) {
    findings.push({ kind: `http.${res.status()}`, page: page.url(), text: `${res.request().method()} ${res.url()}` });
  }
});

async function visit(route) {
  await page.goto(base + route, { waitUntil: "networkidle", timeout: 30000 });
  await page.waitForTimeout(1500);
  for (const v of await page.evaluate(() => window.__csp)) findings.push({ kind: "csp", page: route, text: JSON.stringify(v) });
}

const links = (hrefs) => hrefs.map((h) => h.split("#")[0]).filter((h) => h && !h.startsWith("/api/"));
await visit("/");
const queue = new Set([...links(await page.$$eval('a[href^="/"]', (as) => as.map((a) => a.getAttribute("href")))), ...extra]);
const seen = new Set(["/"]);
for (const route of queue) {
  if (seen.has(route)) continue;
  seen.add(route);
  await visit(route);
  for (const more of links(await page.$$eval('a[href^="/"]', (as) => as.map((a) => a.getAttribute("href"))))) queue.add(more);
}
await context.clearCookies();
await visit("/login");
await visit("/findings");
await browser.close();

const counts = {};
for (const f of findings) counts[f.kind] = (counts[f.kind] ?? 0) + 1;
for (const f of findings) console.log(`${f.kind}\t${f.page}\t${f.text}`);
fs.writeFileSync(path.join(path.dirname(authPath), "csp-findings.json"), JSON.stringify(findings, null, 1));
console.log(JSON.stringify({ pages: seen.size + 1, ...counts }));
