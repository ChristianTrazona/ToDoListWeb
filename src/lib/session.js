// Session helpers — replaces PHP's session_start() with D1-backed sessions.
export const SESSION_COOKIE = "todo_session";
export const SESSION_MAX_AGE = 60 * 60 * 24 * 7; // 7 days

export function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

export function serializeCookie(name, value, { maxAge = SESSION_MAX_AGE, secure = false } = {}) {
  let cookie = `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax`;
  if (maxAge >= 0) cookie += `; Max-Age=${maxAge}`;
  if (secure) cookie += "; Secure";
  return cookie;
}

export function randomToken(bytes = 32) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function createSession(env, userId) {
  const token = randomToken(32);
  await env.DB.prepare("INSERT INTO sessions (id, user_id, created_at) VALUES (?, ?, ?)")
    .bind(token, userId, new Date().toISOString())
    .run();
  return token;
}

export async function loadSession(request, env) {
  const token = readCookie(request, SESSION_COOKIE);
  if (!token) return { token: null, user: null };
  const user = await env.DB.prepare(
    `SELECT u.id, u.full_name, u.email, u.role, u.account_status
       FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.id = ? LIMIT 1`,
  )
    .bind(token)
    .first();
  return { token, user: user ?? null };
}

export async function destroySession(request, env) {
  const token = readCookie(request, SESSION_COOKIE);
  if (token) {
    await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(token).run();
  }
  return serializeCookie(SESSION_COOKIE, "", { maxAge: 0, secure: isSecure(request) });
}

export function isSecure(request) {
  return new URL(request.url).protocol === "https:";
}
