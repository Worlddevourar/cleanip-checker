/**
 * CleanIP Checker — Telegram Stars backend (Cloudflare Worker, no build step)
 *
 * Endpoints
 *   GET  /                              health check
 *   POST /create-invoice                {plan, init_data} -> {invoice_link}
 *   POST /webhook                       Telegram Bot API webhook
 *   POST /entitlement                   {init_data} -> caller's entitlement
 *   POST /consume                       {init_data, kind: pro|bulk}
 *
 * Identity comes ONLY from Telegram WebApp initData, HMAC-validated
 * server-side against the bot token. Client-sent user_id/stars are ignored.
 *
 * Secrets / bindings (see README.md)
 *   env.BOT_TOKEN       (secret, required)  BotFather token. Never hardcode it.
 *   env.WEBHOOK_SECRET  (secret, optional)  must match setWebhook secret_token
 *   env.ENTITLEMENTS    (KV, optional)      entitlement storage
 *   env.MINI_APP_URL    (var, optional)     defaults to the GitHub Pages URL
 *   env.ALLOWED_ORIGIN  (var, optional)     CORS origin for the mini app
 *
 * Prices are enforced here. Any `stars` value sent by the client is ignored.
 */

const DEFAULT_MINI_APP_URL = "https://worlddevourar.github.io/cleanip-checker/";
const DEFAULT_ALLOWED_ORIGIN = "https://worlddevourar.github.io";
const BOT_USERNAME = "CleanIPCheckerBot";

// Plan ids and prices must match site/index.html (data-plan / data-stars).
// Durations: pro/bulk are single-use credits that stay valid for 30 days
// after purchase; daypass is unlimited Pro + Bulk for 24 hours.
const PLANS = {
  pro: {
    stars: 25,
    title: "CleanIP Pro check",
    label: "Pro check (1 IP)",
    description:
      "One deep check: full signal report, leak tests and fix list. " +
      "Single-use credit, valid for 30 days.",
    kind: "credit",
    credits: 1,
    validMs: 30 * 24 * 60 * 60 * 1000,
  },
  bulk: {
    stars: 50,
    title: "CleanIP Bulk list",
    label: "Bulk list (up to 20)",
    description:
      "Check up to 20 proxies/IPs in one go. " +
      "Single-use credit, valid for 30 days.",
    kind: "credit",
    credits: 1,
    validMs: 30 * 24 * 60 * 60 * 1000,
  },
  daypass: {
    stars: 75,
    title: "CleanIP Day pass",
    label: "Day pass (24 hours)",
    description: "Unlimited Pro + Bulk checks for 24 hours.",
    kind: "pass",
    credits: null, // unlimited while active
    validMs: 24 * 60 * 60 * 1000,
  },
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    try {
      if (url.pathname === "/" && request.method === "GET") {
        return json(request, env, {
          ok: true,
          service: "cleanip-checker-backend",
          bot: "@" + BOT_USERNAME,
          bot_token_configured: Boolean(env.BOT_TOKEN),
          kv_configured: Boolean(env.ENTITLEMENTS),
          plans: Object.fromEntries(
            Object.entries(PLANS).map(([id, p]) => [id, p.stars])
          ),
        });
      }

      if (url.pathname === "/create-invoice") {
        if (request.method !== "POST") return json(request, env, { error: "method_not_allowed" }, 405);
        return await createInvoice(request, env);
      }

      if (url.pathname === "/webhook") {
        if (request.method !== "POST") return json(request, env, { error: "method_not_allowed" }, 405);
        return await handleWebhook(request, env, ctx);
      }

      if (url.pathname === "/entitlement") {
        if (request.method !== "POST") return json(request, env, { error: "method_not_allowed" }, 405);
        return await getEntitlement(request, env);
      }

      if (url.pathname === "/consume") {
        if (request.method !== "POST") return json(request, env, { error: "method_not_allowed" }, 405);
        return await consumeCredit(request, env);
      }

      return json(request, env, { error: "not_found" }, 404);
    } catch (err) {
      console.error("unhandled error", err && err.stack ? err.stack : err);
      return json(request, env, { error: "internal_error" }, 500);
    }
  },
};

/* ---------------- POST /create-invoice ---------------- */

async function createInvoice(request, env) {
  if (!env.BOT_TOKEN) {
    return json(request, env, { error: "bot_token_not_configured" }, 500);
  }
  const body = await readJsonBody(request);
  if (!body) return json(request, env, { error: "invalid_json" }, 400);

  const planId = typeof body.plan === "string" ? body.plan : "";
  const plan = PLANS[planId];
  if (!plan) return json(request, env, { error: "unknown_plan" }, 400);

  const auth = await validateInitData(body.init_data, env.BOT_TOKEN);
  if (!auth.ok) {
    // Outside Telegram (or forged/stale initData) there is no verified
    // payer to credit, so refuse rather than sell an orphan invoice.
    return json(request, env, { error: "open_in_telegram" }, 401);
  }
  if (!rateLimit(`invoice:${auth.userId}`, 10, 60_000)) {
    return json(request, env, { error: "rate_limited" }, 429);
  }

  // NOTE: body.stars / body.user_id are deliberately ignored.
  const payload = JSON.stringify({ v: 1, plan: planId, user_id: auth.userId, ts: Date.now() });
  const result = await tg(env, "createInvoiceLink", {
    title: plan.title,
    description: plan.description,
    payload,
    provider_token: "", // empty for Telegram Stars (XTR)
    currency: "XTR",
    prices: [{ label: plan.label, amount: plan.stars }],
  });
  if (!result.ok) {
    console.error("createInvoiceLink failed", result.description);
    return json(request, env, { error: "telegram_error" }, 502);
  }
  return json(request, env, { invoice_link: result.result, plan: planId, stars: plan.stars });
}

/* ---------------- POST /webhook ---------------- */

async function handleWebhook(request, env, ctx) {
  if (!env.WEBHOOK_SECRET) {
    console.error("WEBHOOK_SECRET not configured — refusing webhook");
    return new Response("not configured", { status: 500 });
  }
  const given = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
  if (!timingSafeEqual(given, env.WEBHOOK_SECRET)) {
    return new Response("unauthorized", { status: 401 });
  }

  let update;
  try {
    update = await request.json();
  } catch {
    return new Response("bad request", { status: 400 });
  }

  // Always ack with 200 once the secret checks out, so Telegram does not
  // retry-storm us; failures are logged instead.
  try {
    if (update.pre_checkout_query) {
      await answerPreCheckout(env, update.pre_checkout_query);
    } else if (update.message) {
      await handleMessage(env, update.message);
    }
  } catch (err) {
    console.error("webhook handler error", err && err.stack ? err.stack : err);
  }

  return new Response("ok", { status: 200 });
}

async function handleMessage(env, message) {
  const chatId = message.chat && message.chat.id;
  if (!chatId) return;

  if (message.successful_payment) {
    await recordPayment(env, message);
    return;
  }

  const text = typeof message.text === "string" ? message.text.trim() : "";
  if (/^\/(start|help)\b/.test(text)) {
    const miniAppUrl = env.MINI_APP_URL || DEFAULT_MINI_APP_URL;
    await tg(env, "sendMessage", {
      chat_id: chatId,
      text:
        "🛡️ Welcome to CleanIP Checker!\n\n" +
        "See yourself the way websites see you — your exit IP, location, ISP, " +
        "proxy/VPN flags, timezone mismatch and IPv6/WebRTC leaks, with a " +
        "clean score out of 100.\n\n" +
        "Tap below to check your connection. Pro, Bulk and Day pass unlocks " +
        "are paid in Telegram Stars ⭐ inside the app.",
      reply_markup: {
        inline_keyboard: [
          [{ text: "🛡️ Check my IP", web_app: { url: miniAppUrl } }],
          [{ text: "Open mini app", url: `https://t.me/${BOT_USERNAME}/cleanip` }],
        ],
      },
    });
    return;
  }

  if (/^\/myplan\b/.test(text)) {
    const userId = message.from && message.from.id;
    const summary = userId ? await entitlementSummary(env, userId) : null;
    await tg(env, "sendMessage", {
      chat_id: chatId,
      text: summary || "No active plan found. Open the mini app to buy Pro, Bulk or a Day pass with Stars ⭐.",
      reply_markup: {
        inline_keyboard: [
          [{ text: "🛡️ Open CleanIP Checker", web_app: { url: env.MINI_APP_URL || DEFAULT_MINI_APP_URL } }],
        ],
      },
    });
  }
  // Anything else: stay quiet.
}

async function answerPreCheckout(env, query) {
  const check = validatePayload(query.invoice_payload, {
    currency: query.currency,
    totalAmount: query.total_amount,
    payerId: query.from && query.from.id,
  });

  if (!check.ok) {
    console.error("pre_checkout rejected:", check.reason);
    await tg(env, "answerPreCheckoutQuery", {
      pre_checkout_query_id: query.id,
      ok: false,
      error_message: "This invoice is no longer valid. Please reopen the mini app and try again.",
    });
    return;
  }

  await tg(env, "answerPreCheckoutQuery", {
    pre_checkout_query_id: query.id,
    ok: true,
  });
}

async function recordPayment(env, message) {
  const sp = message.successful_payment;
  const payerId = message.from && message.from.id;
  const chatId = message.chat && message.chat.id;

  const check = validatePayload(sp.invoice_payload, {
    currency: sp.currency,
    totalAmount: sp.total_amount,
    payerId,
  });

  if (!check.ok) {
    // Money already moved; never silently drop it. Log loudly and tell the
    // user to keep the receipt so it can be sorted out manually.
    console.error("successful_payment with invalid payload:", check.reason, "charge:", sp.telegram_payment_charge_id || null);
    if (chatId) {
      await tg(env, "sendMessage", {
        chat_id: chatId,
        text:
          "⭐ Payment received, but we couldn't match it to a plan automatically. " +
          "Please keep your Telegram receipt and contact the bot owner — your Stars are safe in the bot balance.",
      });
    }
    return;
  }

  const { planId, plan, userId } = check;
  const now = Date.now();
  let stored = false;
  let duplicate = false;
  let expiresAt = now + plan.validMs;

  if (env.ENTITLEMENTS) {
    const key = `user:${userId}`;
    const existing = await readEntitlement(env, userId);
    const record = existing || { user_id: userId, plans: {}, processed_charges: [] };
    record.plans = record.plans || {};
    record.processed_charges = record.processed_charges || [];

    const chargeId = sp.telegram_payment_charge_id;
    if (chargeId && record.processed_charges.includes(chargeId)) {
      duplicate = true; // webhook retry — do not credit twice
      const current = record.plans[planId];
      if (current && current.expires_at) expiresAt = current.expires_at;
    } else {
      const current = record.plans[planId];
      const stillValid = current && current.expires_at && current.expires_at > now;

      if (plan.kind === "pass") {
        // Extend from the later of now / current expiry so renewals stack.
        expiresAt = Math.max(now, stillValid ? current.expires_at : 0) + plan.validMs;
        record.plans[planId] = {
          kind: "pass",
          credits: null,
          expires_at: expiresAt,
          updated_at: now,
        };
      } else {
        expiresAt = now + plan.validMs;
        record.plans[planId] = {
          kind: "credit",
          credits: (stillValid ? current.credits || 0 : 0) + plan.credits,
          // Keep the furthest expiry so old credits don't lose time.
          expires_at: Math.max(expiresAt, stillValid ? current.expires_at : 0),
          updated_at: now,
        };
        expiresAt = record.plans[planId].expires_at;
      }

      if (chargeId) {
        record.processed_charges.push(chargeId);
        record.processed_charges = record.processed_charges.slice(-100);
      }
      record.last_payment = {
        plan: planId,
        stars: sp.total_amount,
        currency: sp.currency,
        telegram_payment_charge_id: chargeId || null,
        at: now,
      };

      // Let KV clean up a day after the last entitlement lapses.
      const latestExpiry = Math.max(
        ...Object.values(record.plans).map((p) => p.expires_at || 0),
        now
      );
      const ttlSeconds = Math.floor((latestExpiry + 24 * 60 * 60 * 1000 - now) / 1000);
      await env.ENTITLEMENTS.put(
        key,
        JSON.stringify(record),
        ttlSeconds >= 60 ? { expirationTtl: ttlSeconds } : undefined
      );
      stored = true;
    }
  } else {
    console.error("ENTITLEMENTS KV not bound — payment not persisted for user", userId);
  }

  if (chatId && !duplicate) {
    const until = new Date(expiresAt).toUTCString();
    const detail =
      plan.kind === "pass"
        ? `Unlimited Pro + Bulk checks until ${until}.`
        : `Your ${plan.label} credit is valid until ${until}.`;
    await tg(env, "sendMessage", {
      chat_id: chatId,
      text:
        `⭐ Thank you! ${plan.title} unlocked (${sp.total_amount} Stars).\n${detail}` +
        (stored
          ? ""
          : "\n\nNote: entitlement storage isn't switched on yet — keep your Telegram receipt."),
      reply_markup: {
        inline_keyboard: [
          [{ text: "🛡️ Open CleanIP Checker", web_app: { url: env.MINI_APP_URL || DEFAULT_MINI_APP_URL } }],
        ],
      },
    });
  }
}

/* ---------------- POST /entitlement + /consume ---------------- */

async function getEntitlement(request, env) {
  const body = await readJsonBody(request);
  if (!body) return json(request, env, { error: "invalid_json" }, 400);
  const auth = await validateInitData(body.init_data, env.BOT_TOKEN);
  if (!auth.ok) return json(request, env, { error: "open_in_telegram" }, 401);
  if (!env.ENTITLEMENTS) {
    return json(request, env, { stored: false, entitlement: null });
  }
  const record = await readEntitlement(env, auth.userId);
  return json(request, env, {
    stored: true,
    entitlement: record ? withActiveFlags(record) : null,
  });
}

// Spend one pro/bulk credit. Day pass holders spend nothing.
// A per-user in-isolate lock serialises spends handled by this isolate.
// KV is still eventually consistent across isolates/regions, so a rare
// cross-isolate double-spend remains possible; see audit notes.
async function consumeCredit(request, env) {
  // Auth is validated inside; lock key is derived after a first parse in wrapper below.
  return consumeCreditLocked(request, env);
}
async function consumeCreditLocked(request, env) {
  const body = await readJsonBody(request);
  if (!body) return json(request, env, { error: "invalid_json" }, 400);
  const kind = body.kind === "pro" || body.kind === "bulk" ? body.kind : null;
  if (!kind) return json(request, env, { error: "unknown_kind" }, 400);
  const auth = await validateInitData(body.init_data, env.BOT_TOKEN);
  if (!auth.ok) return json(request, env, { error: "open_in_telegram" }, 401);
  if (!rateLimit(`consume:${auth.userId}`, 30, 60_000)) {
    return json(request, env, { error: "rate_limited" }, 429);
  }
  if (!env.ENTITLEMENTS) return json(request, env, { error: "storage_not_configured" }, 500);

  return withUserLock(auth.userId, async () => {
  const record = await readEntitlement(env, auth.userId);
  const now = Date.now();
  const plans = (record && record.plans) || {};
  const pass = plans.daypass;
  if (pass && pass.expires_at > now) {
    return json(request, env, { ok: true, via: "daypass", entitlement: withActiveFlags(record) });
  }
  const credit = plans[kind];
  if (!credit || !(credit.expires_at > now) || !(credit.credits > 0)) {
    return json(request, env, { error: "no_credit", kind }, 403);
  }
  credit.credits -= 1;
  credit.updated_at = now;
  const latestExpiry = Math.max(...Object.values(plans).map((p) => p.expires_at || 0), now);
  const ttlSeconds = Math.floor((latestExpiry + 24 * 60 * 60 * 1000 - now) / 1000);
  await env.ENTITLEMENTS.put(
    `user:${auth.userId}`, JSON.stringify(record),
    ttlSeconds >= 60 ? { expirationTtl: ttlSeconds } : undefined
  );
  return json(request, env, { ok: true, via: "credit", entitlement: withActiveFlags(record) });
  });
}

async function readEntitlement(env, userId) {
  if (!env.ENTITLEMENTS) return null;
  const raw = await env.ENTITLEMENTS.get(`user:${userId}`);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    console.error("corrupt entitlement record for user", userId);
    return null;
  }
}

function withActiveFlags(record) {
  const now = Date.now();
  const plans = {};
  for (const [id, p] of Object.entries(record.plans || {})) {
    plans[id] = {
      ...p,
      active: Boolean(p.expires_at && p.expires_at > now && (p.credits === null || p.credits > 0)),
    };
  }
  return { plans }; // never expose charge ids / payment metadata to clients
}

async function entitlementSummary(env, userId) {
  const record = await readEntitlement(env, userId);
  if (!record) return null;
  const view = withActiveFlags(record);
  const lines = Object.entries(view.plans)
    .filter(([, p]) => p.active)
    .map(([id, p]) => {
      const until = new Date(p.expires_at).toUTCString();
      return p.credits === null
        ? `• ${PLANS[id] ? PLANS[id].title : id} — unlimited until ${until}`
        : `• ${PLANS[id] ? PLANS[id].title : id} — ${p.credits} credit(s), valid until ${until}`;
    });
  return lines.length ? "⭐ Your active plan(s):\n" + lines.join("\n") : null;
}

/* ---------------- helpers ---------------- */

function validatePayload(payload, { currency, totalAmount, payerId }) {
  let data;
  try {
    data = JSON.parse(payload || "");
  } catch {
    return { ok: false, reason: "payload_not_json" };
  }
  if (data.v !== 1) return { ok: false, reason: "bad_version" };
  const ts = Number(data.ts);
  if (!Number.isFinite(ts) || ts > Date.now() + 5 * 60_000 || Date.now() - ts > 7 * 24 * 60 * 60_000)
    return { ok: false, reason: "stale_payload" };
  const plan = PLANS[data.plan];
  if (!plan) return { ok: false, reason: "unknown_plan" };
  if (currency !== "XTR") return { ok: false, reason: "wrong_currency" };
  if (totalAmount !== plan.stars) return { ok: false, reason: "amount_mismatch" };
  const userId = Number(data.user_id);
  if (!Number.isSafeInteger(userId) || userId <= 0) return { ok: false, reason: "bad_user_id" };
  if (payerId && Number(payerId) !== userId) return { ok: false, reason: "payer_mismatch" };
  return { ok: true, planId: data.plan, plan, userId };
}

async function tg(env, method, params) {
  const res = await fetch(`https://api.telegram.org/bot${env.BOT_TOKEN}/${method}`, {
    method: "POST",
    signal: AbortSignal.timeout(10_000),
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  const data = await res.json().catch(() => ({ ok: false, description: "non-json response" }));
  if (!data.ok) console.error(`Telegram ${method} failed:`, data.description);
  return data;
}

function corsHeaders(request, env) {
  const allowed = env.ALLOWED_ORIGIN || DEFAULT_ALLOWED_ORIGIN;
  const origin = request.headers.get("Origin") || "";
  const headers = {
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
  if (origin === allowed) headers["Access-Control-Allow-Origin"] = origin;
  return headers;
}

function json(request, env, body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", ...corsHeaders(request, env) },
  });
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/* ---------------- initData validation ----------------
 * Telegram WebApp initData: secret = HMAC_SHA256(key="WebAppData",
 * message=bot_token); hash = HMAC_SHA256(key=secret,
 * message=data_check_string) hex, where data_check_string is all
 * fields except hash, sorted by key, "key=value" joined with "\n".
 */
async function validateInitData(initData, botToken) {
  if (!botToken || typeof initData !== "string" || !initData || initData.length > 8192) {
    return { ok: false, reason: "missing" };
  }
  let params;
  try { params = new URLSearchParams(initData); } catch { return { ok: false, reason: "parse" }; }
  const hash = params.get("hash") || "";
  if (!/^[a-f0-9]{64}$/i.test(hash)) return { ok: false, reason: "bad_hash" };
  const pairs = [];
  for (const [k, v] of params.entries()) if (k !== "hash") pairs.push([k, v]);
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : 1));
  const dataCheckString = pairs.map(([k, v]) => `${k}=${v}`).join("\n");

  const enc = new TextEncoder();
  const secretKey = await crypto.subtle.importKey(
    "raw", enc.encode("WebAppData"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const secret = await crypto.subtle.sign("HMAC", secretKey, enc.encode(botToken));
  const checkKey = await crypto.subtle.importKey(
    "raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = await crypto.subtle.sign("HMAC", checkKey, enc.encode(dataCheckString));
  const expected = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  if (!timingSafeEqual(expected, hash.toLowerCase())) return { ok: false, reason: "hmac_mismatch" };

  const authDate = Number(params.get("auth_date")) * 1000;
  if (!Number.isFinite(authDate) || Date.now() - authDate > 24 * 60 * 60_000 ||
      authDate > Date.now() + 5 * 60_000) {
    return { ok: false, reason: "stale_auth_date" };
  }
  let user;
  try { user = JSON.parse(params.get("user") || ""); } catch { return { ok: false, reason: "bad_user" }; }
  const userId = Number(user && user.id);
  if (!Number.isSafeInteger(userId) || userId <= 0) return { ok: false, reason: "bad_user_id" };
  return { ok: true, userId };
}

async function readJsonBody(request) {
  const len = Number(request.headers.get("Content-Length") || 0);
  if (len > 16_384) return null;
  try {
    const text = await request.text();
    if (text.length > 16_384) return null;
    const body = JSON.parse(text);
    return body && typeof body === "object" ? body : null;
  } catch { return null; }
}

// Isolate-local sliding window. Blunts spam; not a hard global limit.
const rateBuckets = new Map();
function rateLimit(key, max, windowMs) {
  const now = Date.now();
  const arr = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
  if (arr.length >= max) { rateBuckets.set(key, arr); return false; }
  arr.push(now);
  rateBuckets.set(key, arr);
  if (rateBuckets.size > 5000) rateBuckets.clear();
  return true;
}

/* Per-user promise-chain mutex (single isolate). Serialises entitlement
 * read-modify-write so parallel /consume calls in this isolate cannot
 * both spend the last credit. Does not make KV globally linearisable. */
const userLocks = new Map();
function withUserLock(userId, fn) {
  const prev = userLocks.get(userId) || Promise.resolve();
  let release;
  const gate = new Promise((r) => { release = r; });
  const chained = prev.then(() => gate);
  userLocks.set(userId, chained);
  return prev.then(fn).finally(() => {
    release();
    if (userLocks.get(userId) === chained) userLocks.delete(userId);
  });
}
