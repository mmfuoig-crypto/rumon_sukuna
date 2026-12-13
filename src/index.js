const ADMINS = [
  ["+201097635617", "ADMIN_17_PASSWORD"],
  ["+201019225119", "ADMIN_19_PASSWORD"],
  ["+201114030189", "ADMIN_89_PASSWORD"],
  ["+201038502146", "ADMIN_46_PASSWORD"]
];
const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { ...JSON_HEADERS, ...headers } });
const norm = s => String(s || "").replace(/[^\d+]/g, "");
const enc = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
const dec = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
async function sign(data, secret) {
  const p = enc(new TextEncoder().encode(JSON.stringify(data)));
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return p + "." + enc(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(p)));
}
async function readSession(req, env) {
  try {
    const c = (req.headers.get("Cookie") || "").split(";").map(x => x.trim()).find(x => x.startsWith("ryomen_session="));
    if (!c) return null;
    const [p, s] = c.slice("ryomen_session=".length).split(".");
    const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.SESSION_SECRET || ""), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    if (!await crypto.subtle.verify("HMAC", k, dec(s), new TextEncoder().encode(p))) return null;
    const d = JSON.parse(new TextDecoder().decode(dec(p)));
    return d.exp > Date.now() ? d : null;
  } catch { return null; }
}
const setCookie = t => `ryomen_session=${t}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=43200`;
const clearCookie = "ryomen_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
async function log(env, phone, event, role) {
  await env.DB.prepare("INSERT INTO auth_logs(phone,event,role,created_at) VALUES(?,?,?,?)").bind(phone, event, role, new Date().toISOString()).run();
}
async function verifyTurnstile(token, req, env) {
  if (!env.TURNSTILE_SECRET_KEY) return { ok: false, reason: "لم يتم إعداد مفتاح Turnstile السري" };
  if (typeof token !== "string" || !token || token.length > 2048) return { ok: false, reason: "أكمل اختبار التحقق أولًا" };
  try {
    const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ secret: env.TURNSTILE_SECRET_KEY, response: token, remoteip: req.headers.get("CF-Connecting-IP") || undefined })
    });
    const result = await r.json();
    if (!result.success || (result.hostname && result.hostname !== new URL(req.url).hostname)) return { ok: false, reason: "فشل التحقق، حاول مرة أخرى" };
    return { ok: true };
  } catch { return { ok: false, reason: "تعذر الاتصال بخدمة التحقق" }; }
}
async function handleApi(req, env) {
  const u = new URL(req.url), p = u.pathname, m = req.method;
  if (p === "/api/health" && m === "GET") return json({ ok: true, service: "ryomen-store", database: "D1" });
  if (p === "/api/customer/login" && m === "POST") {
    const b = await req.json();
    const check = await verifyTurnstile(b.turnstileToken, req, env);
    if (!check.ok) return json({ error: check.reason }, 403);
    const phone = norm(b.phone);
    if (!b.name || phone.replace(/\D/g, "").length < 8 || !b.gameName || !b.gameId || !["freefire", "pubg", "roblox"].includes(b.game)) return json({ error: "راجع بيانات العميل" }, 400);
    const id = "C" + phone.replace(/\D/g, "");
    await env.DB.prepare(`INSERT INTO customers(id,name,phone,game_name,game_id,game,country,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name,game_name=excluded.game_name,game_id=excluded.game_id,game=excluded.game,country=excluded.country,updated_at=excluded.updated_at`).bind(id, b.name, phone, b.gameName, b.gameId, b.game, b.country || "EG", new Date().toISOString()).run();
    const t = await sign({ sub: id, phone, role: "customer", exp: Date.now() + 43200000 }, env.SESSION_SECRET);
    return json({ ok: true }, 200, { "Set-Cookie": setCookie(t) });
  }
  if (p === "/api/auth/login" && m === "POST") {
    const b = await req.json(), phone = norm(b.phone), a = ADMINS.find(x => x[0] === phone);
    if (!a || !env[a[1]] || String(b.password || "") !== env[a[1]]) {
      await log(env, phone || "unknown", "login_failed", "admin");
      return json({ error: "رقم الأدمن أو كلمة المرور غير صحيحة" }, 401);
    }
    const t = await sign({ sub: phone, phone, role: "admin", exp: Date.now() + 43200000 }, env.SESSION_SECRET);
    await log(env, phone, "login", "admin");
    return json({ ok: true }, 200, { "Set-Cookie": setCookie(t) });
  }
  if (p === "/api/auth/logout" && m === "POST") {
    const s = await readSession(req, env); if (s) await log(env, s.phone, "logout", s.role);
    return json({ ok: true }, 200, { "Set-Cookie": clearCookie });
  }
  if (p === "/api/orders" && m === "POST") {
    const s = await readSession(req, env); if (!s || s.role !== "customer") return json({ error: "سجل دخول العميل أولًا" }, 401);
    const b = await req.json(), id = "RY" + Date.now().toString(36).toUpperCase();
    await env.DB.prepare(`INSERT INTO orders(id,customer_id,customer_name,phone,game,game_name,game_id,item,price,currency,type,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(id, s.sub, b.name, s.phone, b.game, b.gameName, b.gameId, b.item, Number(b.price) || 0, b.currency || "EGP", b.type || "topup", "جديد", new Date().toISOString()).run();
    return json({ ok: true, orderId: id });
  }
  if (p === "/api/orders/mine" && m === "GET") {
    const s = await readSession(req, env); if (!s || s.role !== "customer") return json({ error: "سجل الدخول" }, 401);
    const r = await env.DB.prepare("SELECT id,item,price,currency,status,created_at FROM orders WHERE customer_id=? ORDER BY created_at DESC").bind(s.sub).all();
    return json({ orders: r.results || [] });
  }
  if (p.startsWith("/api/admin/")) {
    const s = await readSession(req, env); if (!s || s.role !== "admin") return json({ error: "صلاحية الإدارة مطلوبة" }, 403);
    if (p === "/api/admin/orders" && m === "GET") { const r = await env.DB.prepare("SELECT * FROM orders ORDER BY created_at DESC LIMIT 300").all(); return json({ orders: r.results || [] }); }
    if (p === "/api/admin/auth-logs" && m === "GET") { const r = await env.DB.prepare("SELECT phone,event,role,created_at FROM auth_logs ORDER BY id DESC LIMIT 200").all(); return json({ logs: r.results || [] }); }
    if (p === "/api/admin/orders/status" && m === "POST") {
      const b = await req.json(), valid = ["جديد", "بانتظار الدفع", "قيد التنفيذ", "مكتمل", "مرفوض"];
      if (!valid.includes(b.status)) return json({ error: "حالة غير صالحة" }, 400);
      await env.DB.prepare("UPDATE orders SET status=? WHERE id=?").bind(b.status, b.id).run(); return json({ ok: true });
    }
  }
  return json({ error: "Not found" }, 404);
}
export default {
  async fetch(req, env) {
    try {
      const u = new URL(req.url);
      if (u.pathname.startsWith("/api/")) return await handleApi(req, env);
      return env.ASSETS.fetch(req);
    } catch (e) { console.error("RYOMEN worker error", e); return json({ error: "خطأ داخلي في السيرفر" }, 500); }
  }
};
