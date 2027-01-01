// Makes frontend/public/AegisAI-User-Manual.pdf from manual.html:  cd e2e && node ../docs/manual/build.mjs
//   <h2 id="key">Title</h2>          a chapter. It gets a number and a line in the list of contents
//   <!--PART name-->                 the chapters after it are listed under this name
//   {p:key}                          the page on which that chapter starts
//   <img … data-marks>               numbered circles, placed where shots.mjs measured them (images/marks.json)
import { execFileSync } from "node:child_process";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
const { chromium } = createRequire(new URL("../../e2e/package.json", import.meta.url))("@playwright/test");

const here = (p) => fileURLToPath(new URL(p, import.meta.url)), draft = here("./.draft.html"), pdf = here("../../frontend/public/AegisAI-User-Manual.pdf");
const marks = JSON.parse(readFileSync(here("./images/marks.json"), "utf8")), parts = [], heads = [];
const text = readFileSync(here("./manual.html"), "utf8")
  .replace(/<!--PART (.*?)-->|<h2 id="(\w+)">(.*?)<\/h2>/g, (_, part, id, title) => {
    if (part) { parts.push([part, []]); return ""; }
    heads.push([id, title]); parts.at(-1)[1].push([heads.length, id, title]);
    return `<h2 id="${id}"><i>${heads.length}</i>${title}</h2>`;
  })
  .replace(/<img src="images\/([\w-]+)\.jpg"([^>]*?) data-marks>/g, (_, name, rest) => {
    if (!marks[name]) throw new Error(`No positions for ${name}. Take the picture again with shots.mjs`);
    return `<span class="shot"><img src="images/${name}.jpg"${rest}>${marks[name].map(([x, y], i) => `<b style="left:${x}%;top:${y}%">${i + 1}</b>`).join("")}</span>`;
  });
// Each numbered picture needs exactly as many explanations as it has numbers.
for (const [, shot, keys] of text.matchAll(/<span class="shot">(.*?)<\/span>[\s\S]*?<ol class="keys">([\s\S]*?)<\/ol>/g)) {
  const a = (shot.match(/<b /g) ?? []).length, b = (keys.match(/<li>/g) ?? []).length;
  if (a !== b) throw new Error(`${shot.match(/images\/[\w-]+/)[0]} has ${a} numbers but ${b} explanations`);
}
/** A title without its tags. Repeated until nothing changes, so that removing one tag cannot leave another behind. */
const plain = (t) => { for (let was; was !== t;) { was = t; t = t.replace(/<[^>]*>/g, ""); } return t.replace(/&amp;/g, "&"); };
const browser = await chromium.launch(), page = await browser.newPage();
async function make(pages) {
  const list = `<div class="cols">${parts.map(([name, items]) => `<section><h3>${name}</h3><ol>${items.map(([n, id, t]) => `<li><i>${n}</i><a href="#${id}">${t}</a><span>${pages[id] ?? "00"}</span></li>`).join("")}</ol></section>`).join("")}</div>`;
  writeFileSync(draft, text.replace("<!--TOC-->", list).replace(/\{p:(\w+)\}/g, (_, id) => {
    if (!heads.some(([h]) => h === id)) throw new Error(`No chapter called ${id}`);
    return `<a href="#${id}">page ${pages[id] ?? "00"}</a>`;
  }));
  await page.goto(`file://${draft}`, { waitUntil: "load" }); await page.evaluate(() => document.fonts.ready);
  const missing = await page.evaluate(() => [...document.images].filter((i) => !i.naturalWidth).map((i) => i.getAttribute("src")));
  if (missing.length) throw new Error(`Pictures are missing: ${missing.join(", ")}`);
  await page.pdf({ path: pdf, preferCSSPageSize: true, printBackground: true, outline: true, tagged: true });
}
/** The page of each chapter: the first one, after the list of contents, on which its number and title stand alone on a line. */
function find() {
  const sheets = execFileSync("pdftotext", ["-layout", pdf, "-"], { encoding: "utf8", maxBuffer: 1e8 }).split("\f"), out = {};
  heads.forEach(([id, t], n) => {
    const line = `${n + 1} ${plain(t)}`, at = sheets.findIndex((s, i) => i > 1 && s.split("\n").some((l) => l.trim().replace(/\s+/g, " ") === line));
    if (at < 0) throw new Error(`Not found in the PDF: ${line}`);
    out[id] = at + 1;
  });
  return { out, total: sheets.length - 1 };
}
await make({}); const { out: pages } = find(); await make(pages); const last = find();
if (JSON.stringify(last.out) !== JSON.stringify(pages)) throw new Error("Page numbers moved between the two passes");
await browser.close(); rmSync(draft);
console.log(`${heads.length} chapters, ${last.total} pages`);
