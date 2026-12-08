const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
const encoder = new TextEncoder();

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(str) {
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function constantTimeEqual(bufA, bufB) {
  if (bufA.length !== bufB.length) return false;
  let diff = 0;
  for (let i = 0; i < bufA.length; i += 1) {
    diff |= bufA[i] ^ bufB[i];
  }
  return diff === 0;
}

async function verifyEnvPassword(candidate, expected) {
  if (typeof candidate !== "string" || !candidate || !expected) return false;
  const hashA = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(candidate)));
  const hashB = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(expected)));
  return constantTimeEqual(hashA, hashB);
}

async function getSigningKey(env) {
  const secretSrc = String(env.SESSION_SECRET || "").trim()
    ? String(env.SESSION_SECRET).trim()
    : `pb-cf-session::${String(env.APP_ACCESS_PASSWORD || "")}`;
  const rawMaterial = new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(secretSrc))
  );
  return crypto.subtle.importKey(
    "raw",
    rawMaterial,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createBearerToken(env) {
  const key = await getSigningKey(env);
  const jtiBytes = crypto.getRandomValues(new Uint8Array(16));
  const payload = {
    jti: bytesToBase64Url(jtiBytes),
    iat: Date.now(),
    exp: Date.now() + TOKEN_TTL_MS
  };
  const encodedPayload = bytesToBase64Url(encoder.encode(JSON.stringify(payload)));
  const sigBuf = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(encodedPayload))
  );
  return `${encodedPayload}.${bytesToBase64Url(sigBuf)}`;
}

async function verifyBearerToken(authHeader, env) {
  if (typeof authHeader !== "string" || !authHeader.startsWith("Bearer ")) {
    return null;
  }
  const token = authHeader.slice(7).trim();
  const dotIdx = token.indexOf(".");
  if (dotIdx <= 0) return null;
  const encodedPayload = token.slice(0, dotIdx);
  const sigPart = token.slice(dotIdx + 1);
  if (!encodedPayload || !sigPart) return null;

  try {
    const key = await getSigningKey(env);
    const sigBytes = base64UrlToBytes(sigPart);
    const ok = await crypto.subtle.verify(
      "HMAC",
      key,
      sigBytes,
      encoder.encode(encodedPayload)
    );
    if (!ok) return null;
    const payloadJson = new TextDecoder().decode(base64UrlToBytes(encodedPayload));
    const payload = JSON.parse(payloadJson);
    if (!payload || typeof payload.exp !== "number" || Date.now() > payload.exp) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

export async function onRequest(context) {
  const { request, env, params } = context;
  const routeParts = Array.isArray(params.route)
    ? params.route
    : params.route
    ? [params.route]
    : [];
  const action = routeParts.join("/").toLowerCase();
  const envPass = String(env.APP_ACCESS_PASSWORD || "").trim();
  const configured = Boolean(envPass);

  if (request.method === "GET" && action === "status") {
    const session = configured
      ? await verifyBearerToken(request.headers.get("authorization"), env)
      : null;
    return jsonResponse({
      configured,
      setupAllowed: false,
      authenticated: Boolean(session),
      runtime: "cloudflare"
    });
  }

  if (request.method === "GET" && action === "verify") {
    const session = configured
      ? await verifyBearerToken(request.headers.get("authorization"), env)
      : null;
    return jsonResponse({ authenticated: Boolean(session) }, session ? 200 : 401);
  }

  if (request.method === "POST" && action === "login") {
    if (!configured) {
      return jsonResponse(
        {
          ok: false,
          error:
            "APP_ACCESS_PASSWORD belum disetel di Cloudflare Pages (Settings -> Variables and Secrets)."
        },
        503
      );
    }
    let body = {};
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, error: "Format permintaan tidak valid." }, 400);
    }
    const password = typeof body?.password === "string" ? body.password : "";
    const valid = await verifyEnvPassword(password, envPass);
    if (!valid) {
      return jsonResponse(
        { ok: false, error: "Password salah. Silakan periksa kembali." },
        401
      );
    }
    const token = await createBearerToken(env);
    return jsonResponse({ ok: true, token });
  }

  if (request.method === "POST" && action === "logout") {
    return jsonResponse({ ok: true });
  }

  return jsonResponse({ error: "Endpoint autentikasi tidak ditemukan." }, 404);
}
