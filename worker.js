// Панель управления подписками. Один администратор: логин/пароль из секретов ADMIN_LOGIN / ADMIN_PASSWORD.
// Данные: KV ROUTES, ключи license:v1:org:<организация> и license:v1:enforce (их читают оба приложения).
const ORG_PREFIX = "license:v1:org:";
const ENFORCE_KEY = "license:v1:enforce";
const SESSION_TTL = 12 * 3600;
const MAX_FAILS = 5;

function json(data, status = 200, headers) {
  return new Response(JSON.stringify(data), { status, headers: Object.assign({ "Content-Type": "application/json", "Cache-Control": "no-store" }, headers || {}) });
}
function todayMsk() { return new Date(Date.now() + 3 * 3600 * 1000).toISOString().slice(0, 10); }
function validDay(v) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(v || ""))) return false;
  const d = new Date(v + "T00:00:00Z");
  return !isNaN(d) && d.toISOString().slice(0, 10) === v;
}
function addDays(day, n) { const d = new Date(day + "T12:00:00Z"); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); }
function normOrg(v) { return String(v || "").trim().toLowerCase().replace(/^@/, ""); }
function validOrg(v) { return /^[a-z0-9._-]{1,64}$/.test(v); }
function stateOf(rec) {
  if (rec.paused === true) return "paused";
  if (rec.enabled === false) return "inactive";
  const t = todayMsk();
  if (rec.startDate && t < rec.startDate) return "inactive";
  if (rec.endDate && t > rec.endDate) return "inactive";
  return "active";
}
async function sha(text) {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(b)).map(x => x.toString(16).padStart(2, "0")).join("");
}
async function safeEqual(a, b) { return (await sha("a:" + a)) === (await sha("a:" + b)); }
function getCookie(request, name) {
  const m = (request.headers.get("Cookie") || "").match(new RegExp("(?:^|; )" + name + "=([^;]*)"));
  return m ? m[1] : "";
}
async function isAuthed(request, env) {
  const tok = getCookie(request, "adm");
  if (!/^[a-f0-9]{64}$/.test(tok)) return false;
  return !!(await env.ROUTES.get("admin-session:" + tok));
}

async function handleLogin(request, env) {
  if (!env.ADMIN_LOGIN || !env.ADMIN_PASSWORD) return json({ error: "Не заданы секреты ADMIN_LOGIN и ADMIN_PASSWORD" }, 500);
  const ip = request.headers.get("CF-Connecting-IP") || "x";
  const failKey = "admin-fail:" + (await sha(ip)).slice(0, 24);
  const fails = Number(await env.ROUTES.get(failKey)) || 0;
  if (fails >= MAX_FAILS) return json({ error: "Слишком много попыток. Повторите через 15 минут." }, 429);
  let body = {}; try { body = await request.json(); } catch (e) {}
  const okL = await safeEqual(String(body.login || ""), env.ADMIN_LOGIN);
  const okP = await safeEqual(String(body.password || ""), env.ADMIN_PASSWORD);
  if (!(okL && okP)) {
    await env.ROUTES.put(failKey, String(fails + 1), { expirationTtl: 900 });
    return json({ error: "Неверный логин или пароль" }, 401);
  }
  const bytes = new Uint8Array(32); crypto.getRandomValues(bytes);
  const tok = Array.from(bytes).map(x => x.toString(16).padStart(2, "0")).join("");
  await env.ROUTES.put("admin-session:" + tok, "1", { expirationTtl: SESSION_TTL });
  return json({ ok: true }, 200, { "Set-Cookie": "adm=" + tok + "; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=" + SESSION_TTL });
}

async function listOrgs(env) {
  const keys = [];
  let cursor;
  do {
    const page = await env.ROUTES.list({ prefix: ORG_PREFIX, limit: 1000, ...(cursor ? { cursor } : {}) });
    keys.push(...(page.keys || []));
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  const recs = await Promise.all(keys.map(k => env.ROUTES.get(k.name, { type: "json" }).catch(() => null)));
  return recs.filter(Boolean).map(r => Object.assign({}, r, { state: stateOf(r) })).sort((a, b) => String(a.name || a.org).localeCompare(String(b.name || b.org), "ru"));
}
async function getEnforce(env) { return (await env.ROUTES.get(ENFORCE_KEY, { type: "json" })) === true; }
function orgKey(org) { return ORG_PREFIX + encodeURIComponent(org); }
async function saveOrg(env, rec) {
  rec.updatedAt = new Date().toISOString();
  await env.ROUTES.put(orgKey(rec.org), JSON.stringify(rec));
  return Object.assign({}, rec, { state: stateOf(rec) });
}

async function handleApi(request, env, url) {
  const path = url.pathname, m = request.method;
  if (path === "/api/login" && m === "POST") return handleLogin(request, env);
  if (!(await isAuthed(request, env))) return json({ error: "Требуется вход" }, 401);
  if (path === "/api/logout" && m === "POST") {
    await env.ROUTES.delete("admin-session:" + getCookie(request, "adm"));
    return json({ ok: true }, 200, { "Set-Cookie": "adm=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0" });
  }
  if (path === "/api/state" && m === "GET") return json({ orgs: await listOrgs(env), enforce: await getEnforce(env), today: todayMsk() });
  if (path === "/api/enforce" && m === "POST") {
    const b = await request.json().catch(() => ({}));
    await env.ROUTES.put(ENFORCE_KEY, JSON.stringify(b.on === true));
    return json({ ok: true, enforce: b.on === true });
  }
  if (path === "/api/orgs" && m === "POST") {
    const b = await request.json().catch(() => ({}));
    const org = normOrg(b.org);
    if (!validOrg(org)) return json({ error: "Организация: латиница, цифры, точка, дефис (часть логина МойСклад после @)" }, 400);
    const start = String(b.startDate || todayMsk()), end = String(b.endDate || "");
    if (!validDay(start) || !validDay(end) || end < start) return json({ error: "Проверьте даты начала и окончания" }, 400);
    if (await env.ROUTES.get(orgKey(org))) return json({ error: "Такая организация уже есть" }, 409);
    const rec = { org, name: String(b.name || org).trim().slice(0, 80), startDate: start, endDate: end, enabled: true, paused: false, createdAt: new Date().toISOString() };
    return json({ ok: true, org: await saveOrg(env, rec) });
  }
  const mm = path.match(/^\/api\/orgs\/([^/]+)(?:\/(extend))?$/);
  if (mm) {
    const org = normOrg(decodeURIComponent(mm[1]));
    const rec = await env.ROUTES.get(orgKey(org), { type: "json" });
    if (!rec) return json({ error: "Организация не найдена" }, 404);
    if (m === "DELETE") { await env.ROUTES.delete(orgKey(org)); return json({ ok: true }); }
    if (mm[2] === "extend" && m === "POST") {
      const base = rec.endDate && rec.endDate > todayMsk() ? rec.endDate : todayMsk();
      rec.endDate = addDays(base, 1);
      if (rec.startDate > rec.endDate) rec.startDate = todayMsk();
      return json({ ok: true, org: await saveOrg(env, rec) });
    }
    if (m === "PUT") {
      const b = await request.json().catch(() => ({}));
      if (typeof b.enabled === "boolean") rec.enabled = b.enabled;
      if (typeof b.paused === "boolean") rec.paused = b.paused;
      if (b.name != null) rec.name = String(b.name).trim().slice(0, 80) || rec.org;
      if (b.startDate != null) { if (!validDay(b.startDate)) return json({ error: "Неверная дата начала" }, 400); rec.startDate = b.startDate; }
      if (b.endDate != null) { if (!validDay(b.endDate)) return json({ error: "Неверная дата окончания" }, 400); rec.endDate = b.endDate; }
      if (rec.endDate < rec.startDate) return json({ error: "Дата окончания раньше даты начала" }, 400);
      return json({ ok: true, org: await saveOrg(env, rec) });
    }
  }
  return json({ error: "Не найдено" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      if (!env.ROUTES) return json({ error: "Хранилище ROUTES не подключено" }, 500);
      if (request.method !== "GET" && request.headers.get("Origin") && new URL(request.headers.get("Origin")).host !== url.host) return json({ error: "Запрещено" }, 403);
      try { return await handleApi(request, env, url); } catch (e) { return json({ error: "Внутренняя ошибка" }, 500); }
    }
    return env.ASSETS.fetch(request);
  }
};
