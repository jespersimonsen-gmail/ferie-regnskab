const ALLOWED_FAMILIES = new Set([
  "Vedbæk",
  "Ålborg",
  "Følle",
  "Hørsholm",
  "Lisbjerg"
]);

const COOKIE_NAME = "ferie_session";
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 30; // 30 dage

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

function timingSafeEqualString(a, b) {
  const enc = new TextEncoder();
  const bufA = enc.encode(String(a || ""));
  const bufB = enc.encode(String(b || ""));
  const maxLen = Math.max(bufA.length, bufB.length);
  let diff = bufA.length ^ bufB.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (bufA[i] || 0) ^ (bufB[i] || 0);
  }
  return diff === 0;
}

function toBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(str) {
  const base64 = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = base64.length % 4 === 0 ? "" : "=".repeat(4 - (base64.length % 4));
  const binary = atob(base64 + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function getHmacKey(secret) {
  const enc = new TextEncoder();
  return crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

async function createSessionToken(family, secret) {
  const payload = {
    family,
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS
  };
  const payloadB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const key = await getHmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payloadB64));
  return `${payloadB64}.${toBase64Url(sig)}`;
}

async function verifySessionToken(token, secret) {
  if (!token || !secret) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [payloadB64, sigB64] = parts;
  try {
    const key = await getHmacKey(secret);
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64Url(sigB64),
      new TextEncoder().encode(payloadB64)
    );
    if (!valid) return null;

    const payloadJson = new TextDecoder().decode(fromBase64Url(payloadB64));
    const payload = JSON.parse(payloadJson);
    if (!payload.family || !ALLOWED_FAMILIES.has(payload.family)) return null;
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;

    return payload;
  } catch {
    return null;
  }
}

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  for (const part of cookieHeader.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return decodeURIComponent(rest.join("="));
  }
  return null;
}

function buildCookieHeader(value, maxAge, isSecure) {
  const parts = [
    `${COOKIE_NAME}=${encodeURIComponent(value)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAge}`
  ];
  if (isSecure) parts.push("Secure");
  return parts.join("; ");
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const isSecure = url.protocol === "https:";

    // Send alt uden for /api/* videre til public/index.html (Static Assets)
    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    if (!env.APP_PASSWORD || !env.AUTH_SECRET) {
      return jsonResponse(
        { error: "Server mangler APP_PASSWORD eller AUTH_SECRET." },
        500
      );
    }

    // 1. POST /api/login
    if (url.pathname === "/api/login" && request.method === "POST") {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Ugyldig JSON-forespørgsel." }, 400);
      }

      const family = String(body.family || "").trim();
      const password = String(body.password || "");

      if (!ALLOWED_FAMILIES.has(family)) {
        return jsonResponse({ error: "Ukendt familienavn." }, 400);
      }

      if (!timingSafeEqualString(password, env.APP_PASSWORD)) {
        return jsonResponse({ error: "Forkert kodeord." }, 401);
      }

      const token = await createSessionToken(family, env.AUTH_SECRET);
      return jsonResponse(
        { ok: true, family },
        200,
        { "Set-Cookie": buildCookieHeader(token, SESSION_TTL_SECONDS, isSecure) }
      );
    }

    // 2. POST /api/logout
    if (url.pathname === "/api/logout" && request.method === "POST") {
      return jsonResponse(
        { ok: true },
        200,
        { "Set-Cookie": buildCookieHeader("", 0, isSecure) }
      );
    }

    // Tjek gyldig session-cookie for alle øvrige /api/* kald
    const token = getCookie(request, COOKIE_NAME);
    const session = await verifySessionToken(token, env.AUTH_SECRET);
    if (!session) {
      return jsonResponse({ error: "Ikke logget ind." }, 401);
    }

    // 3. GET /api/me
    if (url.pathname === "/api/me" && request.method === "GET") {
      return jsonResponse({ authenticated: true, family: session.family });
    }

    // 4. GET /api/state?projectId=default
    if (url.pathname === "/api/state" && request.method === "GET") {
      const projectId = (url.searchParams.get("projectId") || "default").trim();
      const row = await env.DB.prepare(
        "SELECT id, name, state_json, version, updated_by, updated_at FROM projects WHERE id = ?"
      )
        .bind(projectId)
        .first();

      if (!row) {
        return jsonResponse({
          exists: false,
          projectId,
          family: session.family,
          state: null,
          version: 0
        });
      }

      return jsonResponse({
        exists: true,
        projectId: row.id,
        name: row.name,
        family: session.family,
        state: JSON.parse(row.state_json),
        version: row.version,
        updatedBy: row.updated_by,
        updatedAt: row.updated_at
      });
    }

    // 5. PUT /api/state?projectId=default
    if (url.pathname === "/api/state" && request.method === "PUT") {
      const projectId = (url.searchParams.get("projectId") || "default").trim();
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Ugyldig JSON." }, 400);
      }

      if (!body || typeof body.state !== "object" || body.state === null) {
        return jsonResponse({ error: "Manglende state-objekt." }, 400);
      }

      const projectName = String(body.name || "Fælles Ferie & Afregning").trim();
      const stateJson = JSON.stringify(body.state);
      const now = new Date().toISOString();
      const updatedBy = session.family;

      const existing = await env.DB.prepare(
        "SELECT version FROM projects WHERE id = ?"
      )
        .bind(projectId)
        .first();

      const nextVersion = existing ? Number(existing.version) + 1 : 1;

      await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO projects (id, name, state_json, version, updated_by, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             name = excluded.name,
             state_json = excluded.state_json,
             version = excluded.version,
             updated_by = excluded.updated_by,
             updated_at = excluded.updated_at`
        ).bind(projectId, projectName, stateJson, nextVersion, updatedBy, now),

        env.DB.prepare(
          `INSERT INTO project_revisions (project_id, version, state_json, updated_by, updated_at)
           VALUES (?, ?, ?, ?, ?)`
        ).bind(projectId, nextVersion, stateJson, updatedBy, now)
      ]);

      // Behold kun de seneste 50 revisioner pr. projekt for at holde databasen slank
      await env.DB.prepare(
        `DELETE FROM project_revisions
         WHERE project_id = ?
           AND id NOT IN (
             SELECT id FROM project_revisions
             WHERE project_id = ?
             ORDER BY version DESC
             LIMIT 50
           )`
      )
        .bind(projectId, projectId)
        .run();

      return jsonResponse({
        ok: true,
        projectId,
        version: nextVersion,
        updatedBy,
        updatedAt: now
      });
    }

    return jsonResponse({ error: "Endpoint findes ikke." }, 404);
  }
};
