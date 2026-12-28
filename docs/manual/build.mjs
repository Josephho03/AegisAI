// Makes frontend/public/AegisAI-User-Manual.pdf from manual.html:  cd e2e && node ../docs/manual/build.mjs
import { execFileSync } from "node:child_process";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
const { chromium } = createRequire(new URL("../../e2e/package.json", import.meta.url))("@playwright/test");

const here = (p) => fileURLToPath(new URL(p, import.meta.url)), draft = here("./.draft.html"), pdf = here("../../frontend/public/AegisAI-User-Manual.pdf");
const source = readFileSync(here("./manual.html"), "utf8");
let n = 0;
const text = source.replace(/<h2>(.*?)<\/h2>/g, (_, t) => `<h2 id="s${++n}">${t}</h2>`), heads = [...text.matchAll(/<h2 id="(s\d+)">(.*?)<\/h2>/g)].map((m) => [m[1], m[2]]);
const plain = (t) => t.split(/[<>]/).filter((_, i) => i % 2 === 0).join("").replace(/&amp;/g, "&");
const browser = await chromium.launch(), page = await browser.newPage();
async function make(pages) {
  const list = `<ol>${heads.map(([id, t]) => `<li><a href="#${id}">${t}</a><i></i><span>${pages[id] ?? "00"}</span></li>`).join("")}</ol>`;
  writeFileSync(draft, text.replace("<!--TOC-->", list));
  await page.goto(`file://${draft}`, { waitUntil: "load" }); await page.evaluate(() => document.fonts.ready);
  const missing = await page.evaluate(() => [...document.images].filter((i) => !i.naturalWidth).map((i) => i.getAttribute("src")));
  if (missing.length) throw new Error(`Pictures are missing: ${missing.join(", ")}`);
  await page.pdf({ path: pdf, preferCSSPageSize: true, printBackground: true, displayHeaderFooter: true, outline: true, tagged: true, headerTemplate: "<span></span>",
    footerTemplate: `<div style="width:100%;padding:0 17mm;font:7.5pt sans-serif;color:#8a8275;display:flex;justify-content:space-between"><span>AegisAI user manual</span><span class="pageNumber"></span></div>` });
}
/** The first page on which each chapter's title stands alone on a line, after the list of chapters itself. */
function find() {
  const sheets = execFileSync("pdftotext", ["-layout", pdf, "-"], { encoding: "utf8", maxBuffer: 1e8 }).split("\f"), out = {};
  for (const [id, t] of heads) { const at = sheets.findIndex((s, i) => i > 1 && s.split("\n").some((l) => l.trim() === plain(t))); if (at < 0) throw new Error(`Not found in the PDF: ${plain(t)}`); out[id] = at + 1; }
  return out;
}
await make({}); const pages = find(); await make(pages);
if (JSON.stringify(find()) !== JSON.stringify(pages)) throw new Error("Page numbers moved between the two passes");
await browser.close(); rmSync(draft);
console.log(`${n} chapters, ${Math.max(...Object.values(pages))}+ pages`);
