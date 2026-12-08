import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DIST_DIR = path.join(__dirname, "dist");

const JS_SYNTAX_TARGETS = [
  "server.js",
  "engine/quiz-engine.js",
  "functions/api/auth/[[route]].js"
];
const INLINE_HTML_JS_TARGETS = [
  "index.html",
  "engine/demo-latihan.html",
  "engine/demo-tka-real-exam.html"
];

const STATIC_FILES = ["index.html", "doku.html", "doku.tracker.html"];
const STATIC_DIRS = ["engine", "public", "originalLayout"];

for (const relFile of JS_SYNTAX_TARGETS) {
  const fullPath = path.join(__dirname, relFile);
  if (fs.existsSync(fullPath)) {
    execFileSync(process.execPath, ["--check", fullPath], { stdio: "inherit" });
  }
}

for (const relHtml of INLINE_HTML_JS_TARGETS) {
  const fullPath = path.join(__dirname, relHtml);
  if (!fs.existsSync(fullPath)) continue;
  const html = fs.readFileSync(fullPath, "utf8");
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  scripts.forEach((match, index) => {
    try {
      // Validate inline script syntax without executing it
      new Function(match[1]);
    } catch (err) {
      throw new Error(`Inline <script> #${index} syntax error in ${relHtml}: ${err.message}`);
    }
  });
}

fs.rmSync(DIST_DIR, { recursive: true, force: true });
fs.mkdirSync(DIST_DIR, { recursive: true });

for (const file of STATIC_FILES) {
  const src = path.join(__dirname, file);
  if (fs.existsSync(src)) {
    fs.copyFileSync(src, path.join(DIST_DIR, file));
  }
}

for (const dir of STATIC_DIRS) {
  const srcDir = path.join(__dirname, dir);
  if (fs.existsSync(srcDir)) {
    fs.cpSync(srcDir, path.join(DIST_DIR, dir), { recursive: true });
  }
}

console.log(`Static build completed -> ${DIST_DIR}`);
