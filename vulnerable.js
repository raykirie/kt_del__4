/**
 * Лабораторная работа 4 — Часть 1 & 2
 * УЯЗВИМОЕ приложение — порт 4000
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
// /search — уязвимый URL-фильтр pREST
//
// pREST фильтрует строки через параметры вида ?field=$eq.value
// ⚠️ УЯЗВИМОСТЬ: ввод вставляется прямо в URL без проверки
//
// Атаки:
//   ?username=$gte.       → все записи (gte пустой строки)
//   ?username=$like.%     → все записи через LIKE %
// ──────────────────────────────────────────────────────────────
app.get("/search", async (c) => {
  const username = c.req.query("username") ?? "";

  // ⚠️ небезопасно
  const url = `${PREST}/lab4/public/users?username=$eq.${username}`;
  console.log(`[REQUEST] ${url}`);

  const res = await fetch(url, { headers: prestHeaders() });
  const data = await res.json();

  return c.json({ rows: data, url });
});

// ──────────────────────────────────────────────────────────────
// /raw — уязвимый сырой SQL через pREST /sql
//
// ⚠️ УЯЗВИМОСТЬ: классическая конкатенация строк
//
// Атаки:
//   ?username=' OR '1'='1
//   ?username=' UNION SELECT id, password, is_admin FROM public.users --
// ──────────────────────────────────────────────────────────────
app.get("/raw", async (c) => {
  const username = c.req.query("username") ?? "";

  // ⚠️ небезопасно
  const sql = `SELECT id, username, is_admin FROM public.users WHERE username = '${username}'`;
  console.log(`[SQL] ${sql}`);

  const res = await fetch(`${PREST}/sql`, {
    method: "POST",
    headers: prestHeaders(),
    body: JSON.stringify({ sql }),
  });

  const data = await res.json();
  return c.json({ rows: data, sql });
});

export default { port: 4000, fetch: app.fetch };
