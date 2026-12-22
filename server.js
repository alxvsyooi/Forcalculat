// Сервер: отдаёт приложение, хранит аккаунты и данные каждого пользователя.
// Без внешних библиотек — только встроенные модули Node.js.
//
// Переменные окружения:
//   DATA_DIR      — папка для данных (на Railway — volume /data)
//   PORT          — порт
//   APP_PASSWORD  — старый пароль синхронизации (для переноса старых данных в аккаунт)
//   SEED_DEBTS    — JSON с начальными долгами, добавляется к старым данным при переносе
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const https = require("https");

const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const USERS_DIR = path.join(DATA_DIR, "users");
const USERS_FILE = path.join(DATA_DIR, "accounts.json");
const SESSIONS_FILE = path.join(DATA_DIR, "sessions.json");
const LEGACY_FILE = path.join(DATA_DIR, "data.json");          // данные старой синхронизации по паролю
const LEGACY_PASSWORD = process.env.APP_PASSWORD || "";

const SESSION_DAYS = 180;      // обычный вход
const TEMP_SESSION_HOURS = 24; // вход с чужого устройства

const STATIC = { "/": "index.html", "/index.html": "index.html", "/manifest.json": "manifest.json",
  "/sw.js": "sw.js", "/qr.js": "qr.js", "/privacy": "privacy.html", "/icon-192.png": "icon-192.png", "/icon-512.png": "icon-512.png" };
const TYPES = { ".html": "text/html; charset=utf-8", ".json": "application/json", ".js": "text/javascript", ".png": "image/png" };

fs.mkdirSync(USERS_DIR, { recursive: true });

// ---------- файлы ----------
function readJSON(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) { return fallback; }
}
function writeJSON(file, obj) {
  const tmp = file + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(obj));
  fs.renameSync(tmp, file);
}
const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const userFile = login => path.join(USERS_DIR, sha(login.toLowerCase()) + ".json");

let accounts = readJSON(USERS_FILE, {});     // login(lowercase) -> { login, salt, hash, created }
let sessions = readJSON(SESSIONS_FILE, {});  // sha(token) -> { login, expires }

// ---------- пароли и сессии ----------
function hashPassword(password, salt) { return crypto.scryptSync(password, salt, 64).toString("hex"); }
function checkPassword(acc, password) {
  const a = Buffer.from(hashPassword(password, acc.salt), "hex"), b = Buffer.from(acc.hash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
// короткое название устройства по User-Agent — для списка «Устройства»
function deviceName(ua) {
  ua = String(ua || "");
  const os = /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Android/.test(ua) ? "Android" : /Windows/.test(ua) ? "Windows" : /Mac OS X|Macintosh/.test(ua) ? "Mac" : /Linux/.test(ua) ? "Linux" : "Устройство";
  const br = /YaBrowser/.test(ua) ? "Яндекс Браузер" : /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox" : /CriOS|Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "";
  return os + (br ? " · " + br : "");
}
function newSession(login, temp, req, app) {
  const token = crypto.randomBytes(32).toString("hex");
  const ms = temp ? TEMP_SESSION_HOURS * 3600e3 : SESSION_DAYS * 86400e3;
  sessions[sha(token)] = { login, expires: Date.now() + ms, created: Date.now(), seen: Date.now(), temp: !!temp,
    device: req ? (app ? "Приложение · " : "") + deviceName(req.headers["user-agent"]) : "", ip: req ? clientIp(req) : "" };
  for (const [k, s] of Object.entries(sessions)) if (s.expires < Date.now()) delete sessions[k];
  writeJSON(SESSIONS_FILE, sessions);
  return token;
}
function sessionOf(req) {
  const m = /^Bearer ([0-9a-f]{64})$/.exec(req.headers.authorization || "");
  if (!m) return null;
  const s = sessions[sha(m[1])];
  if (!s || s.expires < Date.now() || !accounts[s.login]) return null;
  // «последний раз заходил» — в памяти сразу, на диск не чаще раза в 10 минут
  if (Date.now() - (s.seen || 0) > 600e3) { s.seen = Date.now(); s.ip = clientIp(req); writeJSON(SESSIONS_FILE, sessions); }
  return { key: sha(m[1]), login: s.login };
}

// ---------- защита от подбора ----------
const attempts = new Map(); // ключ -> { count, until }
function tooMany(key, limit, minutes) {
  const now = Date.now(), a = attempts.get(key);
  if (!a || a.until < now) { attempts.set(key, { count: 1, until: now + minutes * 60e3 }); return false; }
  a.count++;
  return a.count > limit;
}
// настоящий IP — последний в X-Forwarded-For (его дописывает прокси Railway); первые значения клиент может подделать
function clientIp(req) { const list = String(req.headers["x-forwarded-for"] || "").split(",").map(x => x.trim()).filter(Boolean); return list.length ? list[list.length - 1] : String(req.socket.remoteAddress || ""); }

// ---------- вход с кодом (TOTP, как в Google Authenticator) ----------
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32enc(buf) { let bits = 0, v = 0, out = ""; for (const b of buf) { v = (v << 8) | b; bits += 8; while (bits >= 5) { out += B32[(v >>> (bits - 5)) & 31]; bits -= 5; } } if (bits) out += B32[(v << (5 - bits)) & 31]; return out; }
function b32dec(str) { let bits = 0, v = 0; const out = []; for (const ch of str.replace(/=+$/, "").toUpperCase()) { const i = B32.indexOf(ch); if (i < 0) continue; v = (v << 5) | i; bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); }
function totpAt(secret, step) {
  const msg = Buffer.alloc(8); msg.writeUInt32BE(Math.floor(step / 2 ** 32), 0); msg.writeUInt32BE(step >>> 0, 4);
  const h = crypto.createHmac("sha1", b32dec(secret)).update(msg).digest(), o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1e6)).padStart(6, "0");
}
// код подходит, если он из текущих ±30 секунд и ещё не использовался
function totpCheck(t, code) {
  code = String(code || "").replace(/\s/g, ""); if (!/^\d{6}$/.test(code)) return false;
  const now = Math.floor(Date.now() / 30e3);
  for (const st of [now - 1, now, now + 1]) if (st > (t.last || 0) && crypto.timingSafeEqual(Buffer.from(totpAt(t.secret, st)), Buffer.from(code))) { t.last = st; return true; }
  return false;
}
// запасные коды на случай потери телефона: одноразовые, храним только хеш
function recoveryUse(t, code) {
  const h = sha(String(code || "").toLowerCase().replace(/[^a-z0-9]/g, "")), i = (t.recovery || []).indexOf(h);
  if (i < 0) return false; t.recovery.splice(i, 1); return true;
}

// ---------- данные пользователя ----------
function loadData(login) { return readJSON(userFile(login), { rev: 0, data: { weeks: {} } }); }
function saveData(login, obj) { snapshot(login); writeJSON(userFile(login), obj); }

// ---------- резервные копии ----------
// Перед записью данных пользователя сохраняем копию того, что было:
// первая запись за день → «ГГГГ-ММ-ДД» (храним 7 дней), перед восстановлением из копии → «restore-<время>» (храним 3).
// Часовых копий больше нет — старые удаляются. Время — по Астане.
const BACKUP_DIR = path.join(DATA_DIR, "backups");
const KEEP = { hour: 0, day: 7, restore: 3 };
const backupDir = login => path.join(BACKUP_DIR, sha(login.toLowerCase()));
const astanaStamp = () => new Date(Date.now() + 5 * 3600e3).toISOString(); // 2026-12-18T07:31:00.000Z (по Астане)
const backupKind = name => name.startsWith("restore-") ? "restore" : name.includes("_") ? "hour" : "day";
function snapshot(login, force) {
  try {
    const src = userFile(login); if (!fs.existsSync(src)) return;
    const dir = backupDir(login); fs.mkdirSync(dir, { recursive: true });
    const st = astanaStamp(), day = st.slice(0, 10), names = force ? ["restore-" + Date.now()] : [day];
    for (const n of names) { const f = path.join(dir, n + ".json"); if (!fs.existsSync(f)) fs.copyFileSync(src, f); }
    const all = fs.readdirSync(dir).filter(f => f.endsWith(".json")).map(f => f.slice(0, -5));
    for (const kind of Object.keys(KEEP)) {
      const list = all.filter(n => backupKind(n) === kind).sort((a, b) => kind === "restore" ? Number(b.slice(8)) - Number(a.slice(8)) : b.localeCompare(a));
      for (const n of list.slice(KEEP[kind])) fs.unlinkSync(path.join(dir, n + ".json"));
    }
  } catch (e) { console.log("Резервная копия не сохранилась:", e.message); }
}
// краткое описание копии, чтобы было понятно, что внутри
function backupInfo(file) {
  const j = readJSON(file, null), d = (j && j.data) || {}, debts = d.debts || {};
  let shifts = 0; for (const w of Object.values(d.weeks || {})) shifts += (w.shifts || []).length;
  let lines = 0; for (const w of Object.values((debts.plan || {}).weeks || {})) lines += (w.lines || []).length;
  return { shifts, people: (debts.people || []).length, debts: (debts.items || []).length, lines };
}
// раз в день — копия списка аккаунтов (30 дней)
function snapshotAccounts() {
  try {
    if (!fs.existsSync(USERS_FILE)) return;
    const dir = path.join(BACKUP_DIR, "_accounts"); fs.mkdirSync(dir, { recursive: true });
    const f = path.join(dir, astanaStamp().slice(0, 10) + ".json"); if (!fs.existsSync(f)) fs.copyFileSync(USERS_FILE, f);
    for (const n of fs.readdirSync(dir).sort().reverse().slice(30)) fs.unlinkSync(path.join(dir, n));
  } catch (e) { console.log("Копия аккаунтов не сохранилась:", e.message); }
}
snapshotAccounts(); setInterval(snapshotAccounts, 3600e3);

// Перенос данных старой синхронизации (по паролю) в новый аккаунт
function claimLegacy(login, legacyPassword) {
  const CLAIMED = LEGACY_FILE + ".claimed";
  if (!LEGACY_PASSWORD || !legacyPassword || fs.existsSync(CLAIMED)) return false; // переносится только один раз
  const a = Buffer.from(legacyPassword), b = Buffer.from(LEGACY_PASSWORD);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  const old = readJSON(LEGACY_FILE, null);
  const data = (old && old.data) || { weeks: {} };
  if (!data.weeks) data.weeks = {};
  if (!data.debts && process.env.SEED_DEBTS) {
    try { data.debts = JSON.parse(process.env.SEED_DEBTS); data.debts.updatedAt = Date.now(); } catch (e) { console.log("SEED_DEBTS: неверный JSON"); }
  }
  saveData(login, { rev: 1, data });
  if (fs.existsSync(LEGACY_FILE)) fs.renameSync(LEGACY_FILE, CLAIMED); else writeJSON(CLAIMED, {});
  return true;
}

// ---------- HTTP ----------
function send(res, code, body) {
  res.writeHead(code, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify(body));
}
function readBody(req, cb) {
  let body = "";
  req.on("data", c => { body += c; if (body.length > 2e6) req.destroy(); });
  req.on("end", () => { let j = null; try { j = JSON.parse(body || "{}"); } catch (e) {} cb(j); });
}
// ================= курсы валют Нацбанка РК =================
// Берём раз в час с nationalbank.kz, храним в rates.json (если Нацбанк недоступен — отдаём последние).
// RATES_URL можно переопределить (для проверки); {date} заменяется на дату ДД.ММ.ГГГГ по Астане.
const RATES_FILE = path.join(DATA_DIR, "rates.json");
const RATES_URL = process.env.RATES_URL || "https://nationalbank.kz/rss/get_rates.cfm?fdate={date}";
let ratesCache = readJSON(RATES_FILE, null), ratesLoading = null;
function astanaDate() { const d = new Date(Date.now() + 5 * 3600e3); return String(d.getUTCDate()).padStart(2, "0") + "." + String(d.getUTCMonth() + 1).padStart(2, "0") + "." + d.getUTCFullYear(); }
function fetchText(url, cb, hops = 0) {
  const r = (url.startsWith("https:") ? https : http).get(url, { timeout: 10000, headers: { "User-Agent": "Mozilla/5.0 (rates)" } }, res => {
    if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && hops < 3) { res.resume(); return fetchText(new URL(res.headers.location, url).href, cb, hops + 1); }
    if (res.statusCode !== 200) { res.resume(); return cb(new Error("HTTP " + res.statusCode)); }
    let body = ""; res.setEncoding("utf8"); res.on("data", c => body += c); res.on("end", () => cb(null, body));
  });
  r.on("timeout", () => r.destroy(new Error("timeout"))); r.on("error", e => cb(e));
}
// <item><title>USD</title><description>470.5</description><quant>1</quant><index>UP</index><change>+1.2</change></item>
function parseNbk(xml) {
  const tag = (s, t) => { const m = new RegExp("<" + t + ">\\s*([^<]*?)\\s*</" + t + ">", "i").exec(s); return m ? m[1] : ""; };
  const rates = {};
  for (const m of xml.matchAll(/<item>([\s\S]*?)<\/item>/gi)) {
    const code = tag(m[1], "title").toUpperCase(), q = Number(tag(m[1], "quant")) || 1;
    const val = Number(tag(m[1], "description").replace(",", ".")), ch = Number(tag(m[1], "change").replace(",", ".")) || 0;
    if (/^[A-Z]{3}$/.test(code) && val > 0) rates[code] = { kzt: +(val / q).toFixed(6), change: +(ch / q).toFixed(6) };
  }
  const date = tag(xml, "date");
  return Object.keys(rates).length ? { date, rates } : null;
}
function getRates(cb) {
  if (ratesCache && Date.now() - ratesCache.fetched < 3600e3) return cb(ratesCache);
  if (!ratesLoading) {
    ratesLoading = [];
    fetchText(RATES_URL.replace("{date}", astanaDate()), (err, xml) => {
      const parsed = !err && parseNbk(xml);
      if (parsed) { ratesCache = { ...parsed, source: "Нацбанк РК", fetched: Date.now() }; writeJSON(RATES_FILE, ratesCache); }
      else { console.log("Курсы Нацбанка не получены:", err ? err.message : "пустой ответ"); if (ratesCache) ratesCache.fetched = Date.now() - 3000e3; } // повторим через 10 минут
      const waiting = ratesLoading; ratesLoading = null; for (const f of waiting) f(ratesCache);
    });
  }
  ratesLoading.push(cb);
}

// ================= сброс пароля через админа =================
// Админы — логины из переменной ADMIN_LOGINS (через запятую). Запросы «забыл пароль» лежат в requests.json.
const ADMINS = String(process.env.ADMIN_LOGINS || "").split(",").map(x => x.trim().toLowerCase()).filter(Boolean);
const isAdmin = login => ADMINS.includes(String(login || "").toLowerCase());
const REQ_FILE = path.join(DATA_DIR, "requests.json");
let resetReqs = readJSON(REQ_FILE, []);
function tempPassword() { const a = "abcdefghjkmnpqrstuvwxyz23456789"; let p = ""; for (const b of crypto.randomBytes(10)) p += a[b % a.length]; return p; }
function deleteAccount(login) {
  const key = login.toLowerCase();
  try { fs.rmSync(userFile(key), { force: true }); } catch (e) {}
  try { fs.rmSync(backupDir(key), { recursive: true, force: true }); } catch (e) {}
  // убираем и из ежедневных копий списка аккаунтов
  const adir = path.join(BACKUP_DIR, "_accounts");
  if (fs.existsSync(adir)) for (const f of fs.readdirSync(adir)) {
    const file = path.join(adir, f), all = readJSON(file, null);
    if (all && all[key]) { delete all[key]; writeJSON(file, all); }
  }
  delete accounts[key]; writeJSON(USERS_FILE, accounts);
  delete pushDb[key]; writeJSON(PUSH_FILE, pushDb);
  resetReqs = resetReqs.filter(r => r.login.toLowerCase() !== key); writeJSON(REQ_FILE, resetReqs);
  dropSessions(key);
}
function dropSessions(login, exceptKey) {
  for (const [k, x] of Object.entries(sessions)) if (x.login === login && k !== exceptKey) delete sessions[k];
  writeJSON(SESSIONS_FILE, sessions);
}

const LOGIN_RE = /^[A-Za-z0-9_.\-А-Яа-яЁё]{3,32}$/;

// ================= расчёт для Siri (повторяет логику приложения) =================
const DAYS = ["Вс", "Пн", "Вт", "Ср", "Чт", "Пт", "Сб"];
const CURS = { KZT: "₸", RUB: "₽", USD: "$", EUR: "€", UZS: "сум", KGS: "сом", BYN: "Br", UAH: "₴", CNY: "¥", TRY: "₺", GEL: "₾", AMD: "֏" };
const iso = d => d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
const parseD = s => { const [y, m, d] = s.split("-").map(Number); return new Date(y, m - 1, d); };
const addDays = (s, n) => { const d = parseD(s); d.setDate(d.getDate() + n); return iso(d); };
const dmy = s => { const d = parseD(s); return DAYS[d.getDay()] + " " + String(d.getDate()).padStart(2, "0") + "." + String(d.getMonth() + 1).padStart(2, "0"); };
const num = x => Math.round(x).toLocaleString("ru-RU").replace(/\u00a0/g, " ");
// «сегодня» по часовому поясу пользователя (приложение передаёт его в данных), иначе по UTC+5
function todayFor(data) {
  const off = data.cache && Number.isFinite(data.cache.tz) ? data.cache.tz : -300;
  return iso(new Date(Date.now() - off * 60000 + new Date().getTimezoneOffset() * 60000));
}
function calcFor(data) {
  const d = data.debts || {}, R = d.settings || { percent: 20, minSales: 35000, minPay: 7000, points: [] };
  const P = R.period || { type: "week", startDow: 1, payDelay: 1 }, base = R.currency || "KZT", rates = d.rates || {};
  const N = P.type === "day" ? 1 : Math.max(1, Math.min(90, Number(P.everyDays) || 10));
  const cfgOf = pt => ({ type: "percent", percent: R.percent, minSales: R.minSales, minPay: R.minPay, fixed: 0, hourly: 0, currency: base, ...((R.pointCfg || {})[pt] || {}) });
  const periodStart = date => {
    const x = parseD(date);
    if (P.type === "month") { const m = Math.max(1, Math.min(28, P.monthStart || 1)); if (x.getDate() < m) x.setMonth(x.getMonth() - 1); x.setDate(m); return iso(x); }
    if (P.type === "halfmonth") { x.setDate(x.getDate() <= 15 ? 1 : 16); return iso(x); }
    if (P.type === "day" || P.type === "custom") { const a = P.anchor || "2026-01-05", diff = Math.round((parseD(date) - parseD(a)) / 864e5); return addDays(a, Math.floor(diff / N) * N); }
    let st = addDays(date, -((x.getDay() - (P.startDow ?? 1) + 7) % 7));
    if (P.type === "2weeks") { const diff = Math.round((parseD(st) - parseD(P.anchor || "2026-01-05")) / 864e5 / 7); if (((diff % 2) + 2) % 2 === 1) st = addDays(st, -7); }
    return st;
  };
  const nextPeriod = k => {
    if (P.type === "month") { const x = parseD(k); x.setMonth(x.getMonth() + 1); return iso(x); }
    if (P.type === "halfmonth") { const x = parseD(k); if (x.getDate() === 1) x.setDate(16); else { x.setMonth(x.getMonth() + 1); x.setDate(1); } return iso(x); }
    if (P.type === "day" || P.type === "custom") return addDays(k, N);
    return addDays(k, P.type === "2weeks" ? 14 : 7);
  };
  const periodEnd = k => addDays(nextPeriod(k), -1);
  const payDate = k => addDays(periodEnd(k), Number(P.payDelay) || 0);
  const shiftPay = s => {
    const c = cfgOf(s.point), sales = Number(s.sales) || 0, none = s.sales === null || s.sales === undefined || s.sales === "";
    if (c.type === "fixed") return Number(c.fixed) || 0;
    if (c.type === "hourly") return (Number(s.hours) || 0) * (Number(c.hourly) || 0);
    if (c.type === "fixedPercent") return (Number(c.fixed) || 0) + sales * (Number(c.percent) || 0) / 100;
    if (none) return Number(c.minPay) || 0;
    return sales < (Number(c.minSales) || 0) ? (Number(c.minPay) || 0) : sales * (Number(c.percent) || 0) / 100;
  };
  const rate = c => !c || c === base ? 1 : (Number(rates[c]) || 1);
  return { R, base, cfgOf, periodStart, periodEnd, payDate, shiftPay, rate, money: (x, c) => num(x) + " " + (CURS[c || base] || c || base) };
}
function summaryText(data) {
  const C = calcFor(data), t = todayFor(data), k = C.periodStart(t), w = (data.weeks || {})[k] || { shifts: [] };
  let pay = 0, extra = 0, missing = 0, multi = false;
  for (const s of w.shifts || []) {
    const c = C.cfgOf(s.point);
    pay += C.shiftPay(s) * C.rate(c.currency); extra += (Number(s.courier) || 0) * C.rate(c.currency);
    if (c.currency !== C.base) multi = true;
    if (((c.type === "percent" || c.type === "fixedPercent") && (s.sales === null || s.sales === undefined)) || (c.type === "hourly" && !s.hours)) missing++;
  }
  const ded = ((data.debts || {}).payments || []).filter(x => x.week === k && x.deduction).reduce((a, x) => a + (Number(x.kzt) || 0), 0);
  const n = (w.shifts || []).length;
  return "К выплате " + (multi ? "примерно " : "") + C.money(pay + extra - ded) + " за " + dmy(k).slice(3) + "–" + dmy(C.periodEnd(k)).slice(3) +
    ", выплата " + dmy(C.payDate(k)).toLowerCase() + ". Смен: " + n + (missing ? ", без данных: " + missing : "") + ".";
}

// ================= ключ для Siri / «Быстрых команд» =================
function loginByKey(key) {
  if (!/^[0-9a-f]{32}$/.test(key || "")) return null;
  for (const [login, a] of Object.entries(accounts)) if (a.apiKey && a.apiKey.length === key.length && crypto.timingSafeEqual(Buffer.from(a.apiKey), Buffer.from(key))) return login;
  return null;
}
function sendText(res, code, text) { res.writeHead(code, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }); res.end(text); }
function siri(req, res, url) {
  const q = new URL(req.url, "http://x").searchParams;
  if (tooMany("siri:" + clientIp(req), 120, 10)) return sendText(res, 429, "Слишком много запросов, попробуй позже.");
  const login = loginByKey(q.get("key") || "");
  if (!login) return sendText(res, 401, "Неверный ключ. Возьми новый в приложении: Настройки → Siri.");
  const cur = loadData(login), data = cur.data;
  if (url === "/api/v1/summary") return sendText(res, 200, summaryText(data));
  if (url === "/api/v1/points") { const C = calcFor(data); return sendText(res, 200, (C.R.points || []).join("\n")); }
  if (url === "/api/v1/report") {
    const c = data.cache || {};
    if (!c.report) return sendText(res, 200, "Отчёт появится после того, как откроешь приложение.");
    return sendText(res, 200, c.report + (c.at && cur.siriAt && cur.siriAt > c.at ? "\n\n(смены, добавленные через Siri, появятся в отчёте после открытия приложения)" : ""));
  }
  if (url === "/api/v1/shift") {
    const C = calcFor(data), pts = C.R.points || [];
    if (!pts.length) return sendText(res, 400, "Сначала добавь точку в приложении.");
    const want = String(q.get("point") || "").trim().toLowerCase();
    const point = want ? pts.find(p => p.toLowerCase() === want) || pts.find(p => p.toLowerCase().includes(want)) : pts[0];
    if (!point) return sendText(res, 400, "Нет точки «" + q.get("point") + "». Есть: " + pts.join(", ") + ".");
    const t = todayFor(data), date = /^\d{4}-\d{2}-\d{2}$/.test(q.get("date") || "") ? q.get("date") : t;
    const numQ = k => { const v = String(q.get(k) || "").replace(/[^0-9.,]/g, "").replace(",", "."); return v === "" ? null : Number(v); };
    const shift = { id: Date.now().toString(36) + crypto.randomBytes(2).toString("hex"), date, point, sales: numQ("sales"), hours: numQ("hours"), courier: numQ("extra") || 0 };
    const k = C.periodStart(date);
    if (!data.weeks) data.weeks = {};
    const w = data.weeks[k] || (data.weeks[k] = { shifts: [] });
    (w.shifts || (w.shifts = [])).push(shift); w.updatedAt = Date.now();
    saveData(login, { ...cur, rev: cur.rev + 1, data, siriAt: Date.now() });
    const c = C.cfgOf(point);
    return sendText(res, 200, "Добавил смену: " + dmy(date) + ", " + point + (shift.sales !== null ? ", продажи " + num(shift.sales) : "") + (shift.hours ? ", " + num(shift.hours) + " ч" : "") +
      " — " + C.money(C.shiftPay(shift), c.currency) + ". " + summaryText(data));
  }
  sendText(res, 404, "Нет такой команды.");
}

// ================= пуши с сервера (Web Push для сайта на экране «Домой») =================
let webpush = null;
try { webpush = require("web-push"); } catch (e) { console.log("web-push не установлен — пуши с сервера выключены"); }
const VAPID_FILE = path.join(DATA_DIR, "vapid.json"), PUSH_FILE = path.join(DATA_DIR, "push.json");
let vapid = null;
if (webpush) {
  vapid = readJSON(VAPID_FILE, null);
  if (!vapid) { vapid = webpush.generateVAPIDKeys(); writeJSON(VAPID_FILE, vapid); }
  webpush.setVapidDetails("mailto:push@zarplata.app", vapid.publicKey, vapid.privateKey);
}
let pushDb = readJSON(PUSH_FILE, {}); // login -> { subs: [], events: [{ at, title, body }] }
const pushUser = login => pushDb[login] || (pushDb[login] = { subs: [], events: [] });
async function pushTick() {
  if (!webpush) return;
  const now = Date.now(); let changed = false;
  for (const [login, u] of Object.entries(pushDb)) {
    const due = u.events.filter(e => e.at <= now);
    if (!due.length) continue;
    u.events = u.events.filter(e => e.at > now); changed = true;
    for (const e of due.filter(e => now - e.at < 6 * 3600e3)) { // старше 6 часов — уже не шлём
      for (const sub of u.subs.slice()) {
        try { await webpush.sendNotification(sub, JSON.stringify({ title: e.title, body: e.body }), { TTL: 3600 }); }
        catch (err) { if (err.statusCode === 404 || err.statusCode === 410) u.subs = u.subs.filter(x => x.endpoint !== sub.endpoint); }
      }
    }
  }
  if (changed) writeJSON(PUSH_FILE, pushDb);
}
setInterval(pushTick, 60e3);
// сразу отправить пуш на все устройства пользователя (кроме сеанса exceptKey — он только что вошёл)
async function pushNow(login, title, body) {
  if (!webpush || !pushDb[login]) return;
  const u = pushDb[login];
  for (const sub of u.subs.slice()) {
    try { await webpush.sendNotification(sub, JSON.stringify({ title, body }), { TTL: 3600 }); }
    catch (err) { if (err.statusCode === 404 || err.statusCode === 410) { u.subs = u.subs.filter(x => x.endpoint !== sub.endpoint); writeJSON(PUSH_FILE, pushDb); } }
  }
}

function api(req, res, url) {
  const ip = clientIp(req);

  if (url === "/api/register" && req.method === "POST") return readBody(req, b => {
    if (!b) return send(res, 400, { error: "Плохой запрос" });
    if (tooMany("reg:" + ip, 5, 60)) return send(res, 429, { error: "Слишком много попыток, попробуй позже" });
    const login = String(b.login || "").trim(), password = String(b.password || "");
    if (!LOGIN_RE.test(login)) return send(res, 400, { error: "Логин: 3–32 символа, буквы, цифры, _ . -" });
    if (password.length < 8) return send(res, 400, { error: "Пароль минимум 8 символов" });
    const key = login.toLowerCase();
    if (accounts[key]) return send(res, 409, { error: "Такой логин уже занят" });
    const salt = crypto.randomBytes(16).toString("hex");
    accounts[key] = { login, salt, hash: hashPassword(password, salt), created: Date.now() };
    writeJSON(USERS_FILE, accounts);
    const migrated = claimLegacy(key, b.legacyPassword);
    send(res, 200, { token: newSession(key, !!b.temp, req, !!b.app), login, migrated });
  });

  if (url === "/api/login" && req.method === "POST") return readBody(req, b => {
    if (!b) return send(res, 400, { error: "Плохой запрос" });
    const key = String(b.login || "").trim().toLowerCase();
    if (tooMany("ip:" + ip, 20, 15) || tooMany("login:" + key, 10, 15)) return send(res, 429, { error: "Слишком много попыток, подожди 15 минут" });
    const acc = accounts[key];
    if (!acc || !checkPassword(acc, String(b.password || ""))) return send(res, 401, { error: "Неверный логин или пароль" });
    // включён вход с кодом: без верного кода из приложения (или запасного) не пускаем
    if (acc.totp && acc.totp.on) {
      if (!b.code) return send(res, 401, { need2fa: true, error: "Введи код из приложения-аутентификатора" });
      const ok = totpCheck(acc.totp, b.code) || recoveryUse(acc.totp, b.code);
      writeJSON(USERS_FILE, accounts);
      if (!ok) return send(res, 401, { need2fa: true, error: "Код не подошёл" });
    }
    attempts.delete("login:" + key);
    const token = newSession(key, !!b.temp, req, !!b.app);
    pushNow(key, "Вход в аккаунт", "Новый вход: " + sessions[sha(token)].device + ". Если это не ты — смени пароль и выйди на других устройствах в «Профиле».", sha(token));
    send(res, 200, { token, login: acc.login, admin: isAdmin(key), mustChange: !!acc.mustChange });
  });

  // «Забыли пароль?»: запрос админу; ответ одинаковый, есть такой логин или нет
  if (url === "/api/reset-request" && req.method === "POST") return readBody(req, b => {
    if (!b) return send(res, 400, { error: "Плохой запрос" });
    if (tooMany("rr:" + ip, 5, 60)) return send(res, 429, { error: "Слишком много запросов, попробуй позже" });
    const login = String(b.login || "").trim().slice(0, 32), contact = String(b.contact || "").trim().slice(0, 100);
    if (!login || !contact) return send(res, 400, { error: "Укажи логин и как с тобой связаться" });
    resetReqs.push({ id: crypto.randomBytes(6).toString("hex"), login, exists: !!accounts[login.toLowerCase()], contact,
      note: String(b.note || "").trim().slice(0, 300), created: Date.now(), status: "new" });
    if (resetReqs.length > 500) resetReqs = resetReqs.slice(-500);
    writeJSON(REQ_FILE, resetReqs);
    send(res, 200, { ok: true });
  });

  if (url.startsWith("/api/v1/")) return siri(req, res, url);
  // курсы — без входа: нужны и гостю, и виджетам на телефоне
  if (url === "/api/rates") return getRates(r => r ? send(res, 200, { date: r.date, source: r.source, updated: r.fetched, rates: r.rates }) : send(res, 503, { error: "Курсы пока недоступны" }));
  if (url === "/api/push/key") return send(res, 200, { key: vapid ? vapid.publicKey : null });

  const s = sessionOf(req);
  if (!s) return send(res, 401, { error: "Нужно войти" });

  if (url === "/api/me") return send(res, 200, { login: accounts[s.login].login, admin: isAdmin(s.login), mustChange: !!accounts[s.login].mustChange, twofa: !!(accounts[s.login].totp && accounts[s.login].totp.on) });

  // устройства, где выполнен вход
  if (url === "/api/sessions" && req.method === "GET") {
    const list = Object.entries(sessions).filter(([, x]) => x.login === s.login && x.expires > Date.now())
      .map(([k, x]) => ({ id: k.slice(0, 16), device: x.device || "Устройство", created: x.created || null, seen: x.seen || null, temp: !!x.temp, current: k === s.key }));
    return send(res, 200, list.sort((a, b) => b.current - a.current || (b.seen || 0) - (a.seen || 0)));
  }
  if (url === "/api/sessions/revoke" && req.method === "POST") return readBody(req, b => {
    const id = String((b && b.id) || "");
    for (const [k, x] of Object.entries(sessions)) if (x.login === s.login && k !== s.key && (id === "others" || k.slice(0, 16) === id)) delete sessions[k];
    writeJSON(SESSIONS_FILE, sessions); send(res, 200, { ok: true });
  });

  // вход с кодом: начать (секрет), включить (проверка кода → запасные коды), выключить (пароль + код)
  if (url === "/api/2fa/setup" && req.method === "POST") {
    const acc = accounts[s.login]; acc.totpPending = b32enc(crypto.randomBytes(20)); writeJSON(USERS_FILE, accounts);
    const label = encodeURIComponent("Зарплата:" + acc.login);
    return send(res, 200, { secret: acc.totpPending, uri: "otpauth://totp/" + label + "?secret=" + acc.totpPending + "&issuer=" + encodeURIComponent("Зарплата") });
  }
  if (url === "/api/2fa/enable" && req.method === "POST") return readBody(req, b => {
    const acc = accounts[s.login];
    if (!acc.totpPending) return send(res, 400, { error: "Начни настройку заново" });
    const t = { secret: acc.totpPending, on: true, last: 0 };
    if (!b || !totpCheck(t, b.code)) return send(res, 400, { error: "Код не подошёл — проверь время на телефоне и попробуй ещё раз" });
    const codes = []; for (let i = 0; i < 8; i++) { const c = crypto.randomBytes(5).toString("hex"); codes.push(c.slice(0, 5) + "-" + c.slice(5)); }
    t.recovery = codes.map(c => sha(c.replace("-", ""))); acc.totp = t; delete acc.totpPending;
    writeJSON(USERS_FILE, accounts); dropSessions(s.login, s.key);
    send(res, 200, { ok: true, recovery: codes });
  });
  if (url === "/api/2fa/disable" && req.method === "POST") return readBody(req, b => {
    const acc = accounts[s.login];
    if (!b || !checkPassword(acc, String(b.password || ""))) return send(res, 401, { error: "Пароль неверный" });
    if (acc.totp && acc.totp.on && !(totpCheck(acc.totp, b.code) || recoveryUse(acc.totp, b.code))) return send(res, 401, { error: "Код не подошёл" });
    delete acc.totp; writeJSON(USERS_FILE, accounts); send(res, 200, { ok: true });
  });

  // админка: запросы на сброс пароля
  if (url.startsWith("/api/admin/")) {
    if (!isAdmin(s.login)) return send(res, 403, { error: "Только для админа" });
    if (url === "/api/admin/requests") return send(res, 200, { requests: resetReqs.slice().reverse() });
    if (url === "/api/admin/reset" && req.method === "POST") return readBody(req, b => {
      const key = String((b && b.login) || "").trim().toLowerCase(), acc = accounts[key];
      if (!acc) return send(res, 404, { error: "Нет такого логина" });
      const pass = tempPassword();
      acc.salt = crypto.randomBytes(16).toString("hex"); acc.hash = hashPassword(pass, acc.salt); acc.mustChange = true;
      delete acc.totp; delete acc.totpPending; // потерял телефон с кодами — сброс через админа выключает вход с кодом
      writeJSON(USERS_FILE, accounts); dropSessions(key);
      for (const r of resetReqs) if (r.login.toLowerCase() === key && r.status === "new") { r.status = "done"; r.doneAt = Date.now(); }
      writeJSON(REQ_FILE, resetReqs);
      send(res, 200, { login: acc.login, password: pass });
    });
    if (url === "/api/admin/close" && req.method === "POST") return readBody(req, b => {
      const r = resetReqs.find(x => x.id === (b && b.id)); if (r) { r.status = "closed"; writeJSON(REQ_FILE, resetReqs); }
      send(res, 200, { ok: true });
    });
    return send(res, 404, { error: "Не найдено" });
  }

  // ключ для Siri: получить (GET), создать новый (POST), удалить (DELETE)
  if (url === "/api/apikey") {
    const acc = accounts[s.login];
    if (req.method === "POST") { acc.apiKey = crypto.randomBytes(16).toString("hex"); writeJSON(USERS_FILE, accounts); }
    if (req.method === "DELETE") { delete acc.apiKey; writeJSON(USERS_FILE, accounts); }
    return send(res, 200, { key: acc.apiKey || null });
  }
  // пуши: подписка устройства и расписание напоминаний (приложение само считает, когда что слать)
  if (url === "/api/push/subscribe" && req.method === "POST") return readBody(req, b => {
    if (!b || !b.sub || !b.sub.endpoint) return send(res, 400, { error: "Нет подписки" });
    const u = pushUser(s.login); u.subs = u.subs.filter(x => x.endpoint !== b.sub.endpoint); u.subs.push(b.sub);
    if (u.subs.length > 10) u.subs = u.subs.slice(-10);
    writeJSON(PUSH_FILE, pushDb); send(res, 200, { ok: true });
  });
  if (url === "/api/push/unsubscribe" && req.method === "POST") return readBody(req, b => {
    const u = pushUser(s.login); u.subs = u.subs.filter(x => !b || x.endpoint !== b.endpoint);
    writeJSON(PUSH_FILE, pushDb); send(res, 200, { ok: true });
  });
  if (url === "/api/push/schedule" && req.method === "POST") return readBody(req, b => {
    const ev = (b && Array.isArray(b.events) ? b.events : []).slice(0, 100)
      .map(e => ({ at: Number(e.at), title: String(e.title || "").slice(0, 100), body: String(e.body || "").slice(0, 300) })).filter(e => e.at > Date.now());
    pushUser(s.login).events = ev; writeJSON(PUSH_FILE, pushDb); send(res, 200, { ok: true, count: ev.length });
  });

  if (url === "/api/logout" && req.method === "POST") {
    delete sessions[s.key]; writeJSON(SESSIONS_FILE, sessions);
    return send(res, 200, { ok: true });
  }

  if (url === "/api/password" && req.method === "POST") return readBody(req, b => {
    const acc = accounts[s.login];
    if (!b || !checkPassword(acc, String(b.old || ""))) return send(res, 401, { error: "Старый пароль неверный" });
    if (String(b.new || "").length < 8) return send(res, 400, { error: "Пароль минимум 8 символов" });
    acc.salt = crypto.randomBytes(16).toString("hex"); acc.hash = hashPassword(String(b.new), acc.salt); delete acc.mustChange;
    writeJSON(USERS_FILE, accounts);
    // выходим на всех других устройствах
    for (const [k, x] of Object.entries(sessions)) if (x.login === s.login && k !== s.key) delete sessions[k];
    writeJSON(SESSIONS_FILE, sessions);
    send(res, 200, { ok: true });
  });

  // удаление аккаунта: пароль (+ код, если включён вход с кодом) → стираем всё, включая резервные копии
  if (url === "/api/account/delete" && req.method === "POST") return readBody(req, b => {
    if (tooMany("del:" + s.login, 5, 15)) return send(res, 429, { error: "Слишком много попыток, подожди 15 минут" });
    const acc = accounts[s.login];
    if (!b || !checkPassword(acc, String(b.password || ""))) return send(res, 401, { error: "Пароль неверный" });
    if (acc.totp && acc.totp.on && !(totpCheck(acc.totp, b.code) || recoveryUse(acc.totp, b.code))) return send(res, 401, { need2fa: true, error: "Код не подошёл" });
    deleteAccount(s.login);
    send(res, 200, { ok: true });
  });

  if (url === "/api/backups" && req.method === "GET") {
    const dir = backupDir(s.login), out = [];
    if (fs.existsSync(dir)) for (const f of fs.readdirSync(dir)) if (f.endsWith(".json")) {
      const file = path.join(dir, f);
      out.push({ id: f.slice(0, -5), kind: backupKind(f), at: fs.statSync(file).mtimeMs, ...backupInfo(file) });
    }
    return send(res, 200, out.sort((a, b) => b.at - a.at));
  }
  if (url === "/api/backups/restore" && req.method === "POST") return readBody(req, b => {
    const id = String((b && b.id) || "");
    if (!/^(\d{4}-\d\d-\d\d(_\d\d)?|restore-\d+)$/.test(id)) return send(res, 400, { error: "Нет такой копии" });
    const old = readJSON(path.join(backupDir(s.login), id + ".json"), null);
    if (!old || !old.data) return send(res, 404, { error: "Нет такой копии" });
    snapshot(s.login, true); // текущее состояние тоже сохраняем — можно будет вернуть
    const cur = loadData(s.login);
    // restoredAt — сигнал устройствам заменить свои данные этой копией, а не сливать
    const next = { rev: cur.rev + 1, data: { ...old.data, restoredAt: Date.now() }, siriAt: cur.siriAt };
    writeJSON(userFile(s.login), next);
    send(res, 200, { rev: next.rev });
  });

  if (url === "/api/data") {
    if (req.method === "GET") return send(res, 200, loadData(s.login));
    if (req.method === "PUT") return readBody(req, msg => {
      if (!msg || !msg.data || typeof msg.data.weeks !== "object") return send(res, 400, { error: "Нет данных" });
      const cur = loadData(s.login);
      if (msg.baseRev !== cur.rev) return send(res, 409, cur); // кто-то успел записать раньше
      if ((cur.data.restoredAt || 0) > (msg.data.restoredAt || 0)) return send(res, 409, cur); // устройство ещё не знает о восстановлении из копии
      if (!msg.data.debts && cur.data.debts) msg.data.debts = cur.data.debts;
      const next = { rev: cur.rev + 1, data: msg.data, siriAt: cur.siriAt };
      saveData(s.login, next);
      send(res, 200, { rev: next.rev });
    });
  }
  send(res, 404, { error: "Не найдено" });
}

// Приложение (APK/IPA) открывает сайт со своего адреса — разрешаем ему обращаться к API
const APP_ORIGINS = ["capacitor://localhost", "https://localhost", "http://localhost"];

http.createServer((req, res) => {
  const url = req.url.split("?")[0];
  // приложение скачивает свежую страницу и обращается к API — для него разрешаем CORS
  const origin = req.headers.origin;
  if (APP_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
    res.setHeader("Access-Control-Allow-Methods", "GET, PUT, POST, DELETE, OPTIONS");
    res.setHeader("Vary", "Origin");
  }
  if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
  // защитные заголовки для всего: только HTTPS, не встраивать в чужие страницы, не угадывать тип файла
  if (req.headers["x-forwarded-proto"] === "https") res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  res.setHeader("X-Frame-Options", "DENY"); res.setHeader("X-Content-Type-Options", "nosniff"); res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
  if (url.startsWith("/api/")) { res.setHeader("Cache-Control", "no-store"); return api(req, res, url); }

  const file = STATIC[url];
  if (req.method !== "GET" || !file) { res.writeHead(404); return res.end("Not found"); }
  fs.readFile(path.join(__dirname, file), (err, buf) => {
    if (err) { res.writeHead(500); return res.end(); }
    const head = { "Content-Type": TYPES[path.extname(file)], "Cache-Control": "no-cache" };
    // CSP: скрипты только свои и pdf.js с cdnjs; данные можно отправлять только на этот сервер — украденный токен некуда унести
    if (file.endsWith(".html")) head["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; " +
      "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' https://cdnjs.cloudflare.com; worker-src 'self' blob: https://cdnjs.cloudflare.com; " +
      "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
    res.writeHead(200, head);
    res.end(buf);
  });
}).listen(PORT, () => console.log("Сервер запущен на порту " + PORT));
