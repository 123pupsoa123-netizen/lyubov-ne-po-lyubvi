// Edge Function: проверка Telegram initData на сервере и выдача JWT для Supabase.
// Секреты (supabase secrets set ...):
//   BOT_TOKEN, ADMIN_TELEGRAM_ID, JWT_SECRET (JWT secret проекта Supabase)
// SUPABASE_URL и SUPABASE_SERVICE_ROLE_KEY доступны автоматически.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";

const enc = new TextEncoder();
const MAX_AGE_SEC = 3600;

const hmac = async (key: ArrayBuffer | Uint8Array, data: string) => {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(data)));
};
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const b64url = (b: Uint8Array | string) =>
  btoa(typeof b === "string" ? b : String.fromCharCode(...b))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function verifyInitData(initData: string, botToken: string) {
  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash) return null;
  params.delete("hash");
  const check = [...params.entries()].map(([k, v]) => `${k}=${v}`).sort().join("\n");
  const secret = await hmac(enc.encode("WebAppData"), botToken);
  const calc = hex(await hmac(secret, check));
  // сравнение за постоянное время
  if (calc.length !== hash.length) return null;
  let diff = 0;
  for (let i = 0; i < calc.length; i++) diff |= calc.charCodeAt(i) ^ hash.charCodeAt(i);
  if (diff !== 0) return null;
  const age = Math.floor(Date.now() / 1000) - Number(params.get("auth_date"));
  if (!(age >= 0 && age <= MAX_AGE_SEC)) return null;
  try { return JSON.parse(params.get("user") ?? ""); } catch { return null; }
}

async function signJwt(payload: Record<string, unknown>, secret: string) {
  const head = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(JSON.stringify(payload));
  const sig = await hmac(enc.encode(secret), `${head}.${body}`);
  return `${head}.${body}.${b64url(sig)}`;
}

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "content-type, authorization, apikey",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const { initData } = await req.json();
    const user = await verifyInitData(String(initData ?? ""), Deno.env.get("BOT_TOKEN")!);
    if (!user?.id) return new Response(JSON.stringify({ error: "invalid_init_data" }), { status: 401, headers: cors });

    const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
    // роль определяется ТОЛЬКО здесь, по серверному секрету
    const role = String(user.id) === Deno.env.get("ADMIN_TELEGRAM_ID") ? "admin" : "reader";

    const { data: profile, error } = await admin.from("profiles").upsert(
      { telegram_id: user.id, username: user.username ?? null, first_name: user.first_name ?? null,
        photo_url: user.photo_url ?? null, role },
      { onConflict: "telegram_id" },
    ).select("id, role, banned").single();
    if (error || !profile) throw error ?? new Error("profile");
    if (profile.banned) return new Response(JSON.stringify({ error: "banned" }), { status: 403, headers: cors });

    const now = Math.floor(Date.now() / 1000);
    const token = await signJwt(
      { aud: "authenticated", role: "authenticated", sub: profile.id, iat: now, exp: now + 3600 },
      Deno.env.get("JWT_SECRET")!,
    );
    return new Response(JSON.stringify({ token, role: profile.role, user_id: profile.id }),
      { headers: { ...cors, "content-type": "application/json" } });
  } catch (e) {
    console.error(e);
    return new Response(JSON.stringify({ error: "server_error" }), { status: 500, headers: cors });
  }
});
