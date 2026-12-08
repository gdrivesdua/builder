import crypto from "node:crypto";
import express from "express";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const AUTH_STORE_PATH = path.join(__dirname, ".pb-admin-auth.json");
const SESSION_SIGNING_KEY =
  String(process.env.SESSION_SECRET || "").trim() || crypto.randomBytes(32).toString("hex");
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
const RATE_WINDOW_MS = 10 * 60 * 1000;
const MAX_FAILED_ATTEMPTS = 12;

const revokedJtis = new Set();
const loginAttemptsByIp = new Map();

app.disable("x-powered-by");
app.use(express.json({ limit: "16kb" }));

function getEnvPassword() {
  return String(process.env.APP_ACCESS_PASSWORD || "").trim();
}

function readClaimedAuthStore() {
  try {
    if (!fs.existsSync(AUTH_STORE_PATH)) return null;
    const raw = fs.readFileSync(AUTH_STORE_PATH, "utf8");
    const parsed = JSON.parse(raw);
    if (
      parsed &&
      typeof parsed.salt === "string" &&
      typeof parsed.hash === "string" &&
      parsed.salt.length >= 16 &&
      parsed.hash.length >= 64
    ) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}

function isAuthConfigured() {
  return Boolean(getEnvPassword()) || Boolean(readClaimedAuthStore());
}

function sha256Equal(inputA, inputB) {
  const hashA = crypto.createHash("sha256").update(String(inputA), "utf8").digest();
  const hashB = crypto.createHash("sha256").update(String(inputB), "utf8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function verifyPassword(candidate) {
  if (typeof candidate !== "string" || !candidate) return false;
  const envPass = getEnvPassword();
  if (envPass) {
    return sha256Equal(candidate, envPass);
  }
  const claimed = readClaimedAuthStore();
  if (!claimed) return false;
  try {
    const derived = crypto.scryptSync(candidate, claimed.salt, 64);
    const stored = Buffer.from(claimed.hash, "hex");
    if (derived.length !== stored.length) return false;
    return crypto.timingSafeEqual(derived, stored);
  } catch {
    return false;
  }
}

function createBearerToken() {
  const payload = {
    jti: crypto.randomBytes(16).toString("hex"),
    iat: Date.now(),
    exp: Date.now() + TOKEN_TTL_MS
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = crypto
    .createHmac("sha256", SESSION_SIGNING_KEY)
    .update(encodedPayload)
    .digest("base64url");
  return `${encodedPayload}.${sig}`;
}

function verifyBearerToken(authHeader) {
  if (typeof authHeader !== "string" || !authHeader.startsWith("Bearer ")) {
    return null;
  }
  const token = authHeader.slice(7).trim();
  const dotIdx = token.indexOf(".");
  if (dotIdx <= 0) return null;
  const encodedPayload = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  if (!encodedPayload || !sig) return null;

  const expectedSig = crypto
    .createHmac("sha256", SESSION_SIGNING_KEY)
    .update(encodedPayload)
    .digest("base64url");
  const sigBuf = Buffer.from(sig, "utf8");
  const expectedBuf = Buffer.from(expectedSig, "utf8");
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }

  try {
    const payload = JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8"));
    if (!payload || typeof payload.exp !== "number" || typeof payload.jti !== "string") {
      return null;
    }
    if (Date.now() > payload.exp || revokedJtis.has(payload.jti)) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

function getClientIp(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (typeof forwarded === "string" && forwarded.trim()) {
    return forwarded.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "unknown";
}

function isRateLimited(ip) {
  const now = Date.now();
  const entry = loginAttemptsByIp.get(ip);
  if (!entry) return false;
  if (now - entry.firstAt > RATE_WINDOW_MS) {
    loginAttemptsByIp.delete(ip);
    return false;
  }
  return entry.count >= MAX_FAILED_ATTEMPTS;
}

function recordFailedAttempt(ip) {
  const now = Date.now();
  const entry = loginAttemptsByIp.get(ip);
  if (!entry || now - entry.firstAt > RATE_WINDOW_MS) {
    loginAttemptsByIp.set(ip, { count: 1, firstAt: now });
  } else {
    entry.count += 1;
  }
}

function clearFailedAttempts(ip) {
  loginAttemptsByIp.delete(ip);
}

app.get("/api/auth/status", (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const configured = isAuthConfigured();
  const session = configured ? verifyBearerToken(req.headers.authorization) : null;
  res.json({
    configured,
    setupAllowed: !configured,
    authenticated: Boolean(session),
    runtime: "node"
  });
});

app.post("/api/auth/setup", (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const ip = getClientIp(req);
  if (isRateLimited(ip)) {
    return res.status(429).json({
      ok: false,
      error: "Terlalu banyak percobaan. Tunggu beberapa menit lalu coba lagi."
    });
  }
  if (isAuthConfigured()) {
    return res.status(409).json({
      ok: false,
      error: "Password akses sudah dikonfigurasi. Silakan masukkan password yang berlaku."
    });
  }
  const password = typeof req.body?.password === "string" ? req.body.password : "";
  if (password.length < 4 || password.length > 128) {
    recordFailedAttempt(ip);
    return res.status(400).json({
      ok: false,
      error: "Password minimal 4 karakter dan maksimal 128 karakter."
    });
  }

  try {
    const salt = crypto.randomBytes(16).toString("hex");
    const hash = crypto.scryptSync(password, salt, 64).toString("hex");
    const payload = JSON.stringify(
      { version: 1, salt, hash, createdAt: new Date().toISOString() },
      null,
      2
    );
    fs.writeFileSync(AUTH_STORE_PATH, payload, { encoding: "utf8", mode: 0o600, flag: "wx" });
    clearFailedAttempts(ip);
    return res.status(201).json({ ok: true, token: createBearerToken() });
  } catch (err) {
    if (err && err.code === "EEXIST") {
      return res.status(409).json({
        ok: false,
        error: "Password akses sudah dibuat oleh permintaan sebelumnya."
      });
    }
    return res.status(500).json({
      ok: false,
      error: "Gagal menyimpan password akses di server."
    });
  }
});

app.post("/api/auth/login", (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const ip = getClientIp(req);
  if (isRateLimited(ip)) {
    return res.status(429).json({
      ok: false,
      error: "Terlalu banyak percobaan password salah. Tunggu beberapa menit lalu coba lagi."
    });
  }
  if (!isAuthConfigured()) {
    return res.status(409).json({
      ok: false,
      error: "Password belum disetel. Buat password akses terlebih dahulu."
    });
  }
  const password = typeof req.body?.password === "string" ? req.body.password : "";
  if (!password || !verifyPassword(password)) {
    recordFailedAttempt(ip);
    return res.status(401).json({
      ok: false,
      error: "Password salah. Silakan periksa kembali."
    });
  }
  clearFailedAttempts(ip);
  return res.json({ ok: true, token: createBearerToken() });
});

app.get("/api/auth/verify", (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (!isAuthConfigured()) {
    return res.status(401).json({ authenticated: false });
  }
  const session = verifyBearerToken(req.headers.authorization);
  if (!session) {
    return res.status(401).json({ authenticated: false });
  }
  return res.json({ authenticated: true });
});

app.post("/api/auth/logout", (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const session = verifyBearerToken(req.headers.authorization);
  if (session && session.jti) {
    revokedJtis.add(session.jti);
  }
  return res.json({ ok: true });
});

app.use((req, res, next) => {
  if (req.path === "/.pb-admin-auth.json" || req.path === "/.env") {
    return res.status(404).end();
  }
  return next();
});

app.use(express.static(__dirname));

app.use((req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Server listening on http://0.0.0.0:${PORT}`);
});
