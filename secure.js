/**
 * Лабораторная работа 4 — Часть 3
 * ЗАЩИЩЁННОЕ приложение — порт 4001
 *
 * Архитектура: Bun + Hono → pREST → PostgreSQL
 */

import { Hono } from "hono";

const app = new Hono();

const PREST = process.env.PREST_URL ?? "http://localhost:3000";

function prestHeaders() {
  return { "Content-Type": "application/json" };
}

// ──────────────────────────────────────────────────────────────
// Логирование подозрительных запросов (доп. задание)
// ──────────────────────────────────────────────────────────────
const SUSPICIOUS = [/'/,  /"/,  /--/, /;/, /\$/, /union/i, /select/i, /drop/i];

function log(username) {
  const ts = new Date().toISOString();
  const hit = SUSPICIOUS.some((p) => p.test(username));
  console.log(`${ts} ${hit ? "⚠️  [SUSPICIOUS]" : "[OK]     "} username="${username}"`);
  return hit;
}

// ──────────────────────────────────────────────────────────────
// Валидация: только [a-zA-Z0-9_], не длиннее 32 символов
// ──────────────────────────────────────────────────────────────
function validate(username) {
  if (!username)              return "Параметр username обязателен";
  if (username.length > 32)   return "Слишком длинное имя";
  if (!/^[a-zA-Z0-9_]+$/.test(username))
    return "Недопустимые символы. Разрешены: a-z, A-Z, 0-9, _";
  return null;
}

// ──────────────────────────────────────────────────────────────
// /search — защищённый эндпоинт
//
// Защита 1: валидация входных данных
// Защита 2: pREST named query (queries/get_user.read.sql)
//           SQL хранится на сервере, пользователь передаёт
//           только значение параметра :username
// Fallback:  URLSearchParams экранирует значение автоматически
// ──────────────────────────────────────────────────────────────
app.get("/search", async (c) => {
  const username = c.req.query("username") ?? "";

  const suspicious = log(username);

  const err = validate(username);
  if (err) return c.json({ error: err }, 400);

  // ✅ Named query — pREST подставляет :username безопасно
  const namedRes = await fetch(`${PREST}/lab4/_QUERIES/get_user`, {
    method: "POST",
    headers: prestHeaders(),
    body: JSON.stringify({ username }),
  });

  if (namedRes.ok) {
    const data = await namedRes.json();
    return c.json({ rows: data, ...(suspicious && { note: "suspicious_attempt_logged" }) });
  }

  // ✅ Fallback: URLSearchParams экранирует спецсимволы
  const params = new URLSearchParams({ "username:text": `$eq.${username}` });
  const fallbackRes = await fetch(`${PREST}/lab4/public/users?${params}`, {
    headers: prestHeaders(),
  });

  if (!fallbackRes.ok) return c.json({ error: "Ошибка базы данных" }, 500);

  const data = await fallbackRes.json();
  return c.json({ rows: data, ...(suspicious && { note: "suspicious_attempt_logged" }) });
});

export default { port: 4001, fetch: app.fetch };
