/**
 * CleanIP Checker — Telegram Stars backend (Cloudflare Worker, no build step)
 *
 * Phase 2: entitlements, the payment ledger, credit reservations and
 * rate limits live in a SQLite Durable Object (LedgerDO). KV is kept
 * only as the legacy store that is lazily migrated into the DO
 * (dual-read cutover); new writes go to the DO only.
 *
 * Endpoints
 *   GET  /                              health check
 *   POST /create-invoice                {plan, init_data} -> {invoice_link}
 *   POST /webhook                       Telegram Bot API webhook
 *   POST /entitlement                   {init_data} -> caller's entitlement
 *   POST /consume                       {init_data, kind: pro|bulk} (legacy)
 *   POST /premium/deep                  {init_data, exit_ip, ...} server-side
 *                                       lookup + scoring, spends a pro credit
 *   POST /premium/bulk                  {init_data, hosts:[...<=20]} spends a
 *                                       bulk credit
 *   POST /admin/reconcile               X-Admin-Secret gated ledger summary
 *   POST /admin/migrate-kv              X-Admin-Secret gated KV -> DO import
 *
 * Identity comes ONLY from Telegram WebApp initData, HMAC-validated
 * server-side against the bot token. Client-sent user_id/stars are ignored.
 *
 * Secrets / bindings (see README.md / wrangler.toml)
 *   env.BOT_TOKEN       (secret, required)  BotFather token. Never hardcode it.
 *   env.WEBHOOK_SECRET  (secret, required)  setWebhook secret_token; also the
 *                                           admin secret (X-Admin-Secret)
 *   env.LEDGER          (Durable Object)    LedgerDO, SQLite-backed
 *   env.ENTITLEMENTS    (KV, legacy)        pre-Phase-2 entitlement records,
 *                                           read only for migration
 *   env.MINI_APP_URL    (var, optional)     defaults to the GitHub Pages URL
 *   env.ALLOWED_ORIGIN  (var, optional)     CORS origin for the mini app
 *
 * Prices are enforced here. Any `stars` value sent by the client is ignored.
 *
 * Fail-closed policy: anything that sells or spends (create-invoice,
 * pre-checkout, consume, premium) refuses to proceed when the DO ledger
 * is missing/unhealthy, and a successful_payment webhook is acked 200
 * only after the DO has committed the payment — otherwise 500 so
 * Telegram retries delivery.
 */

const DEFAULT_MINI_APP_URL = "https://worlddevourar.github.io/cleanip-checker/";
const DEFAULT_ALLOWED_ORIGIN = "https://worlddevourar.github.io";
const BOT_USERNAME = "CleanIPCheckerBot";

const RESERVATION_TTL_MS = 120_000; // credit hold while a premium lookup runs
const DO_OP_TIMEOUT_MS = 5_000;
const DO_HEALTH_TIMEOUT_MS = 2_500;
const LOOKUP_TIMEOUT_MS = 6_000; // per lookup provider
const LOOKUP_MAX_BYTES = 65_536; // response size cap for lookup providers
const BULK_MAX_HOSTS = 20;
const BULK_CONCURRENCY = 5;
const BULK_ITEM_TIMEOUT_MS = 12_000;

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

class StorageUnavailable extends Error {
  constructor(message) {
    super(message || "storage_unavailable");
    this.name = "StorageUnavailable";
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    try {
      const route = url.pathname;
      if (route === "/" && request.method === "GET") return await health(request, env);
      if (route === "/create-invoice") return await postOnly(request, env, () => createInvoice(request, env));
      if (route === "/webhook") return await postOnly(request, env, () => handleWebhook(request, env, ctx));
      if (route === "/entitlement") return await postOnly(request, env, () => getEntitlement(request, env));
      if (route === "/consume") return await postOnly(request, env, () => consumeCredit(request, env));
      if (route === "/premium/deep") return await postOnly(request, env, () => premiumDeep(request, env));
      if (route === "/premium/bulk") return await postOnly(request, env, () => premiumBulk(request, env));
      if (route === "/admin/reconcile") return await postOnly(request, env, () => adminReconcile(request, env));
      if (route === "/admin/migrate-kv") return await postOnly(request, env, () => adminMigrateKv(request, env));
      return json(request, env, { error: "not_found" }, 404);
    } catch (err) {
      if (err instanceof StorageUnavailable) {
        console.error("storage unavailable:", err.message);
        return json(request, env, { error: "storage_unavailable" }, 503);
      }
      console.error("unhandled error", err && err.stack ? err.stack : err);
      return json(request, env, { error: "internal_error" }, 500);
    }
  },
};

function postOnly(request, env, handler) {
  if (request.method !== "POST") return json(request, env, { error: "method_not_allowed" }, 405);
  return handler();
}

async function health(request, env) {
  const storageHealthy = await probeStorage(env);
  return json(request, env, {
    ok: true,
    service: "cleanip-checker-backend",
    bot: "@" + BOT_USERNAME,
    bot_token_configured: Boolean(env.BOT_TOKEN),
    kv_configured: Boolean(env.ENTITLEMENTS),
    do_configured: Boolean(env.LEDGER),
    storage_healthy: storageHealthy,
    plans: Object.fromEntries(
      Object.entries(PLANS).map(([id, p]) => [id, p.stars])
    ),
  });
}

/* ---------------- Durable Object access (worker side) ----------------
 *
 * A single global DO instance ("global-v1") serialises every ledger,
 * credit and rate-limit mutation. That buys trivially consistent
 * single-writer semantics (no cross-isolate double-spend, idempotent
 * payment recording, global rate limits) at current scale. The known
 * bottleneck: all paid traffic funnels through one object in one
 * location, so throughput/latency are capped by that instance. If
 * volume ever outgrows it, shard by user id and move the global
 * rate limits / reconciliation to an aggregate — the op protocol
 * below is the seam where that change would land.
 */
function ledgerStub(env) {
  if (!env.LEDGER || typeof env.LEDGER.idFromName !== "function" ||
      typeof env.LEDGER.get !== "function") {
    throw new StorageUnavailable("LEDGER binding missing");
  }
  try {
    return env.LEDGER.get(env.LEDGER.idFromName("global-v1"));
  } catch (err) {
    throw new StorageUnavailable("LEDGER stub failed: " + (err && err.message));
  }
}

// Internal op protocol: POST /op {op, ...params} on the stub only.
// Business outcomes (no_credit, rate limited, duplicate payment) come
// back as HTTP 200 JSON with ok:false / allowed:false; transport or
// storage failures throw StorageUnavailable so callers fail closed.
async function doOp(env, op, params = {}, timeoutMs = DO_OP_TIMEOUT_MS) {
  const stub = ledgerStub(env);
  const call = (async () => {
    const res = await stub.fetch("https://ledger.internal/op", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ op, ...params }),
    });
    let data = null;
    try { data = await res.json(); } catch { /* handled below */ }
    if (!res.ok || !data || typeof data !== "object") {
      throw new StorageUnavailable(`DO op ${op} failed (HTTP ${res.status})`);
    }
    return data;
  })();
  call.catch(() => {}); // avoid unhandled rejection if the timeout wins
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(
      () => reject(new StorageUnavailable(`DO op ${op} timed out`)), timeoutMs);
  });
  try {
    return await Promise.race([call, timeout]);
  } catch (err) {
    if (err instanceof StorageUnavailable) throw err;
    throw new StorageUnavailable(`DO op ${op} error: ` + (err && err.message));
  } finally {
    clearTimeout(timer);
  }
}

async function probeStorage(env) {
  try {
    const r = await doOp(env, "health", {}, DO_HEALTH_TIMEOUT_MS);
    return r.ok === true;
  } catch {
    return false;
  }
}

// Global (cross-isolate) rate limit via the DO. Throws
// StorageUnavailable when the DO is unreachable: callers fail closed.
async function checkRateLimit(env, key, max, windowMs = 60_000) {
  const r = await doOp(env, "rate_limit", { key, max, window_ms: windowMs });
  return r.allowed === true;
}

/* Lazy KV -> DO migration (dual-read cutover). Before any op that
 * reads or writes a user's entitlement, import their legacy KV record
 * (plans + processed charges) into the ledger exactly once — the DO
 * side is idempotent via migration_log markers, so racing isolates
 * cannot double-credit. Cached per isolate after a successful check;
 * a failure throws so paid paths fail closed instead of silently
 * dropping pre-Phase-2 credits.
 */
const migratedUsers = new Set();
async function ensureMigrated(env, userId) {
  if (migratedUsers.has(userId)) return;
  if (env.ENTITLEMENTS) {
    let record = null;
    try {
      record = await readKvRecord(env, userId);
    } catch (err) {
      throw new StorageUnavailable("KV read failed: " + (err && err.message));
    }
    if (record) {
      await doOp(env, "migrate_record", { user_id: userId, record });
    }
  }
  if (migratedUsers.size > 5000) migratedUsers.clear();
  migratedUsers.add(userId);
}

async function readKvRecord(env, userId) {
  if (!env.ENTITLEMENTS) return null;
  const raw = await env.ENTITLEMENTS.get(`user:${userId}`);
  if (!raw) return null;
  try {
    const record = JSON.parse(raw);
    return record && typeof record === "object" ? record : null;
  } catch {
    console.error("corrupt KV entitlement record for user", userId);
    return null;
  }
}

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

  // Fail closed: never sell a credit we might not be able to record.
  if (!(await probeStorage(env))) {
    return json(request, env, { error: "storage_unavailable" }, 503);
  }
  if (!(await checkRateLimit(env, `invoice:${auth.userId}`, 10))) {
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

  const update = await readJsonBody(request);
  if (!update) return new Response("bad request", { status: 400 });

  try {
    if (update.pre_checkout_query) {
      await answerPreCheckout(env, update.pre_checkout_query);
    } else if (update.message && update.message.successful_payment) {
      // Ack 200 ONLY after the DO commits the payment. A storage
      // failure returns 500 so Telegram redelivers the update; the
      // ledger's UNIQUE charge id makes redelivery idempotent.
      await recordPayment(env, update.message);
    } else if (update.message) {
      await handleMessage(env, update.message);
    }
  } catch (err) {
    const isPayment = Boolean(update.message && update.message.successful_payment);
    console.error("webhook handler error", err && err.stack ? err.stack : err);
    if (isPayment) return new Response("storage error", { status: 500 });
    // Non-payment updates: ack so Telegram does not retry-storm us.
  }

  return new Response("ok", { status: 200 });
}

async function handleMessage(env, message) {
  const chatId = message.chat && message.chat.id;
  if (!chatId) return;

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
    let summary = null;
    if (userId) {
      try {
        await ensureMigrated(env, userId);
        const r = await doOp(env, "get_entitlement", { user_id: userId });
        summary = entitlementSummary(r.entitlement);
      } catch (err) {
        console.error("/myplan storage error", err && err.message);
        summary = "Plan storage is temporarily unavailable — please try again in a minute.";
      }
    }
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

  let rejectReason = check.ok ? null : check.reason;
  if (check.ok) {
    // Fail closed before money moves: if the ledger is unhealthy (or
    // the legacy KV record cannot be migrated), refuse the checkout
    // rather than take Stars we cannot credit.
    try {
      if (!(await probeStorage(env))) rejectReason = "storage_unhealthy";
      else await ensureMigrated(env, check.userId);
    } catch (err) {
      console.error("pre_checkout storage check failed", err && err.message);
      rejectReason = "storage_unhealthy";
    }
  }

  if (rejectReason) {
    console.error("pre_checkout rejected:", rejectReason);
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
  const chargeId = typeof sp.telegram_payment_charge_id === "string" &&
    sp.telegram_payment_charge_id
    ? sp.telegram_payment_charge_id
    : null;

  const check = validatePayload(sp.invoice_payload, {
    currency: sp.currency,
    totalAmount: sp.total_amount,
    payerId,
  });

  if (!check.ok) {
    // Money already moved and a redelivery cannot fix a bad payload,
    // so ack 200. Best-effort: park the charge in the ledger as
    // invalid_payload for manual reconciliation, and tell the user.
    console.error("successful_payment with invalid payload:", check.reason,
      "charge:", chargeId);
    let alreadyCredited = false;
    if (chargeId) {
      try {
        const r = await doOp(env, "record_invalid_payment", {
          charge_id: chargeId,
          user_id: Number.isSafeInteger(Number(payerId)) ? Number(payerId) : null,
          stars: Number.isSafeInteger(sp.total_amount) ? sp.total_amount : null,
          currency: typeof sp.currency === "string" ? sp.currency.slice(0, 8) : null,
        });
        alreadyCredited = r.existing_status === "credited" ||
          r.existing_status === "migrated";
      } catch (err) {
        console.error("could not ledger invalid payment", err && err.message);
      }
    }
    if (chatId && !alreadyCredited) {
      await tg(env, "sendMessage", {
        chat_id: chatId,
        text:
          "⭐ Payment received, but we couldn't match it to a plan automatically. " +
          "Please keep your Telegram receipt and contact the bot owner — your Stars are safe in the bot balance.",
      }).catch(() => {});
    }
    return;
  }

  const { planId, plan, userId } = check;

  // Migrate legacy KV credits first so the new payment stacks on top
  // of them instead of shadowing them. Throws on storage failure,
  // which the webhook turns into a 500 for Telegram redelivery.
  await ensureMigrated(env, userId);

  const result = await doOp(env, "record_payment", {
    charge_id: chargeId || `missing:${userId}:${Date.now()}`,
    user_id: userId,
    plan: planId,
    stars: sp.total_amount,
    currency: sp.currency,
  });
  if (!result.ok) {
    // e.g. charge id already ledgered for a different user/plan.
    // Throwing -> 500 -> redelivery; if it persists it needs a human,
    // and the ledger row is the evidence. Never ack-and-drop money.
    throw new StorageUnavailable("record_payment rejected: " + (result.error || "unknown"));
  }

  if (chatId && !result.duplicate) {
    const until = new Date(result.expires_at).toUTCString();
    const detail =
      plan.kind === "pass"
        ? `Unlimited Pro + Bulk checks until ${until}.`
        : `Your ${plan.label} credit is valid until ${until}.`;
    // The payment is committed; a failed thank-you must not turn into
    // a 500 (redelivery would be a harmless duplicate, but noisy).
    await tg(env, "sendMessage", {
      chat_id: chatId,
      text: `⭐ Thank you! ${plan.title} unlocked (${sp.total_amount} Stars).\n${detail}`,
      reply_markup: {
        inline_keyboard: [
          [{ text: "🛡️ Open CleanIP Checker", web_app: { url: env.MINI_APP_URL || DEFAULT_MINI_APP_URL } }],
        ],
      },
    }).catch((err) => console.error("thank-you message failed", err && err.message));
  }
}

/* ---------------- POST /entitlement + /consume ---------------- */

async function authenticate(request, env, body) {
  const auth = await validateInitData(body && body.init_data, env.BOT_TOKEN);
  if (!auth.ok) return { error: json(request, env, { error: "open_in_telegram" }, 401) };
  return { userId: auth.userId };
}

async function getEntitlement(request, env) {
  const body = await readJsonBody(request);
  if (!body) return json(request, env, { error: "invalid_json" }, 400);
  const auth = await authenticate(request, env, body);
  if (auth.error) return auth.error;
  // Rate limit + read both hit the DO; if it is down this throws
  // StorageUnavailable -> 503 (never serve a stale KV entitlement).
  if (!(await checkRateLimit(env, `entitlement:${auth.userId}`, 60))) {
    return json(request, env, { error: "rate_limited" }, 429);
  }
  await ensureMigrated(env, auth.userId);
  const r = await doOp(env, "get_entitlement", { user_id: auth.userId });
  return json(request, env, { stored: true, entitlement: r.entitlement || null });
}

// Legacy spend-one-credit endpoint, kept for compatibility. The DO
// performs an atomic reserve+commit, so parallel calls can no longer
// double-spend the last credit. Day pass holders spend nothing.
async function consumeCredit(request, env) {
  const body = await readJsonBody(request);
  if (!body) return json(request, env, { error: "invalid_json" }, 400);
  const kind = body.kind === "pro" || body.kind === "bulk" ? body.kind : null;
  if (!kind) return json(request, env, { error: "unknown_kind" }, 400);
  const auth = await authenticate(request, env, body);
  if (auth.error) return auth.error;
  if (!(await checkRateLimit(env, `consume:${auth.userId}`, 30))) {
    return json(request, env, { error: "rate_limited" }, 429);
  }
  await ensureMigrated(env, auth.userId);
  const r = await doOp(env, "consume", { user_id: auth.userId, kind });
  if (!r.ok) {
    return json(request, env,
      { error: "no_credit", kind, entitlement: r.entitlement || null }, 403);
  }
  return json(request, env, { ok: true, via: r.via, entitlement: r.entitlement });
}

/* ---------------- POST /premium/deep ----------------
 * Server-side deep check: reserve a pro credit (or day pass), look the
 * exit IP up from the Worker, score it server-side, then commit the
 * reservation. A lookup failure releases the credit (refund) so the
 * user never pays for a check we could not perform.
 */
async function premiumDeep(request, env) {
  const body = await readJsonBody(request);
  if (!body) return json(request, env, { error: "invalid_json" }, 400);
  const auth = await authenticate(request, env, body);
  if (auth.error) return auth.error;
  if (!(await checkRateLimit(env, `premium:${auth.userId}`, 30))) {
    return json(request, env, { error: "rate_limited" }, 429);
  }

  // Validate everything before reserving, so bad input never holds a credit.
  const exitIp = firstString(body.exit_ip, body.exitIp);
  if (!exitIp || !isValidIP(exitIp)) {
    return json(request, env, { error: "invalid_exit_ip" }, 400);
  }
  const deviceTz = optionalString(body.device_tz ?? body.deviceTz, 64);
  if (deviceTz === false ||
      (deviceTz && !/^[A-Za-z][A-Za-z0-9_+-]*(\/[A-Za-z0-9_+-]+)*$/.test(deviceTz))) {
    return json(request, env, { error: "invalid_device_tz" }, 400);
  }
  const lang = optionalString(body.lang, 35);
  if (lang === false) return json(request, env, { error: "invalid_lang" }, 400);

  const hasIpv6Field = "ipv6" in body;
  const ipv6 = body.ipv6 == null ? null : firstString(body.ipv6);
  if (hasIpv6Field && body.ipv6 != null && (!ipv6 || !isValidIPv6(ipv6))) {
    return json(request, env, { error: "invalid_ipv6" }, 400);
  }
  const ipv6CountryRaw = body.ipv6_country ?? body.ipv6Country;
  const ipv6Country = ipv6CountryRaw == null ? null
    : (typeof ipv6CountryRaw === "string" && /^[A-Za-z]{2}$/.test(ipv6CountryRaw)
      ? ipv6CountryRaw.toUpperCase() : false);
  if (ipv6Country === false) {
    return json(request, env, { error: "invalid_ipv6_country" }, 400);
  }
  const hasWebrtcField = "webrtc_leak" in body || "webrtcLeak" in body;
  const webrtcRaw = body.webrtc_leak ?? body.webrtcLeak;
  const webrtcLeak = webrtcRaw == null ? null : firstString(webrtcRaw);
  if (hasWebrtcField && webrtcRaw != null && (!webrtcLeak || !isValidIP(webrtcLeak))) {
    return json(request, env, { error: "invalid_webrtc_leak" }, 400);
  }

  await ensureMigrated(env, auth.userId);
  const reservation = await doOp(env, "reserve", { user_id: auth.userId, kind: "pro" });
  if (!reservation.ok) {
    return json(request, env,
      { error: "no_credit", kind: "pro", entitlement: reservation.entitlement || null }, 403);
  }

  let info;
  try {
    info = await lookupIP(exitIp);
  } catch (err) {
    console.error("premium deep lookup failed", err && err.message);
    const released = await releaseReservation(env, reservation.reservation_id);
    return json(request, env,
      { error: "lookup_failed", credit_released: released }, 502);
  }

  const scored = scoreInfo(info, {
    deviceTz: deviceTz || "",
    lang: lang || "",
    ipv6Checked: hasIpv6Field,
    ipv6,
    ipv6Country,
    webrtcChecked: hasWebrtcField,
    webrtcLeak,
  });
  const entitlement = await commitReservation(env, reservation);
  return json(request, env, {
    ok: true,
    info,
    scored,
    entitlement,
    via: reservation.via,
  });
}

/* ---------------- POST /premium/bulk ---------------- */

async function premiumBulk(request, env) {
  const body = await readJsonBody(request, 32_768);
  if (!body) return json(request, env, { error: "invalid_json" }, 400);
  const auth = await authenticate(request, env, body);
  if (auth.error) return auth.error;
  if (!(await checkRateLimit(env, `bulk:${auth.userId}`, 10))) {
    return json(request, env, { error: "rate_limited" }, 429);
  }

  if (!Array.isArray(body.hosts) || body.hosts.length === 0 ||
      body.hosts.length > BULK_MAX_HOSTS) {
    return json(request, env, { error: "invalid_hosts" }, 400);
  }
  // Sanitise each entry (strip scheme/credentials/path/port). Invalid
  // entries become per-item errors; only an all-invalid list is a 400,
  // so one typo does not burn or block the whole credit.
  const entries = body.hosts.map((raw) => {
    const host = typeof raw === "string" ? parseHost(raw) : null;
    return { host, valid: Boolean(host) };
  });
  if (!entries.some((e) => e.valid)) {
    return json(request, env, { error: "invalid_hosts" }, 400);
  }

  await ensureMigrated(env, auth.userId);
  const reservation = await doOp(env, "reserve", { user_id: auth.userId, kind: "bulk" });
  if (!reservation.ok) {
    return json(request, env,
      { error: "no_credit", kind: "bulk", entitlement: reservation.entitlement || null }, 403);
  }

  const results = await mapWithConcurrency(entries, BULK_CONCURRENCY, async (entry) => {
    if (!entry.valid) {
      return { host: null, ip: null, score: null, kind: null, city: null,
        country: null, isp: null, ok: false, error: "invalid_host" };
    }
    try {
      const ip = await resolveHost(entry.host, BULK_ITEM_TIMEOUT_MS);
      const info = await lookupIP(ip, BULK_ITEM_TIMEOUT_MS);
      const scored = scoreInfo(info, {});
      return {
        host: entry.host, ip, score: scored.score, kind: scored.kind,
        city: info.city || null, country: info.country || null,
        isp: info.isp || null, ok: true, error: null,
      };
    } catch (err) {
      console.error("bulk item failed", entry.host, err && err.message);
      return { host: entry.host, ip: null, score: null, kind: null,
        city: null, country: null, isp: null, ok: false, error: "lookup_failed" };
    }
  });

  if (!results.some((r) => r.ok)) {
    const released = await releaseReservation(env, reservation.reservation_id);
    return json(request, env, {
      error: "lookup_failed",
      credit_released: released,
      results,
      entitlement: reservation.entitlement,
    }, 502);
  }

  const entitlement = await commitReservation(env, reservation);
  return json(request, env, {
    ok: true,
    results,
    entitlement,
    via: reservation.via,
  });
}

async function releaseReservation(env, reservationId) {
  try {
    const r = await doOp(env, "release_reservation", { reservation_id: reservationId });
    return r.ok === true;
  } catch (err) {
    // The reservation's 120s expiry sweep refunds the credit anyway.
    console.error("release_reservation failed", err && err.message);
    return false;
  }
}

async function commitReservation(env, reservation) {
  try {
    const r = await doOp(env, "commit_reservation",
      { reservation_id: reservation.reservation_id });
    if (r.ok && r.entitlement) return r.entitlement;
    console.error("commit_reservation not ok", r.error || "unknown");
  } catch (err) {
    // The check already succeeded and the credit was held at reserve
    // time; if commit cannot be recorded the expiry sweep may refund
    // it. Deliver the result rather than charging twice — log loudly.
    console.error("commit_reservation failed", err && err.message);
  }
  return reservation.entitlement;
}

/* ---------------- Admin endpoints ----------------
 * Gated by X-Admin-Secret matching WEBHOOK_SECRET (timing-safe).
 * Responses carry counts/summaries only — no charge ids, no secrets.
 */
function checkAdmin(request, env) {
  // Prefer a dedicated ADMIN_SECRET when set; fall back to WEBHOOK_SECRET.
  const expected = env.ADMIN_SECRET || env.WEBHOOK_SECRET;
  if (!expected) return { status: 503, error: "admin_not_configured" };
  const given = request.headers.get("X-Admin-Secret") || "";
  if (!timingSafeEqual(given, expected)) {
    return { status: 401, error: "unauthorized" };
  }
  return null;
}

async function adminReconcile(request, env) {
  const denied = checkAdmin(request, env);
  if (denied) return json(request, env, { error: denied.error }, denied.status);
  await drainBody(request);
  const r = await doOp(env, "reconcile", {});
  const stats = await doOp(env, "stats", {}).catch(() => null);
  return json(request, env, {
    ok: true,
    counts: r.counts,
    mismatches: r.mismatches,
    stats: stats ? stats.stats : null,
  });
}

async function adminMigrateKv(request, env) {
  const denied = checkAdmin(request, env);
  if (denied) return json(request, env, { error: denied.error }, denied.status);
  await drainBody(request);
  if (!env.ENTITLEMENTS) {
    return json(request, env, { error: "kv_not_configured" }, 503);
  }
  if (!(await probeStorage(env))) {
    return json(request, env, { error: "storage_unavailable" }, 503);
  }

  let scanned = 0, migrated = 0, alreadyMigrated = 0;
  let chargesImported = 0, errors = 0;
  let cursor;
  do {
    const page = await env.ENTITLEMENTS.list({
      prefix: "user:", limit: 1000, ...(cursor ? { cursor } : {}),
    });
    for (const key of page.keys || []) {
      scanned += 1;
      const userId = Number(String(key.name).slice("user:".length));
      if (!Number.isSafeInteger(userId) || userId <= 0) { errors += 1; continue; }
      try {
        const record = await readKvRecord(env, userId);
        if (!record) { errors += 1; continue; }
        const r = await doOp(env, "migrate_record", { user_id: userId, record });
        if (r.migrated) migrated += 1; else alreadyMigrated += 1;
        chargesImported += r.charges_imported || 0;
        if (migratedUsers.size > 5000) migratedUsers.clear();
        migratedUsers.add(userId);
      } catch (err) {
        errors += 1;
        console.error("migrate-kv item failed", err && err.message);
      }
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);

  return json(request, env, {
    ok: true,
    scanned,
    migrated,
    already_migrated: alreadyMigrated,
    charges_imported: chargesImported,
    errors,
  });
}

async function drainBody(request) {
  // Admin calls take no meaningful body; consume (bounded) and ignore.
  try {
    const text = await request.text();
    if (text.length > 16_384) { /* ignored either way */ }
  } catch { /* no body */ }
}

function entitlementSummary(entitlement) {
  if (!entitlement || !entitlement.plans) return null;
  const lines = Object.entries(entitlement.plans)
    .filter(([, p]) => p.active)
    .map(([id, p]) => {
      const until = new Date(p.expires_at).toUTCString();
      return p.credits === null
        ? `• ${PLANS[id] ? PLANS[id].title : id} — unlimited until ${until}`
        : `• ${PLANS[id] ? PLANS[id].title : id} — ${p.credits} credit(s), valid until ${until}`;
    });
  return lines.length ? "⭐ Your active plan(s):\n" + lines.join("\n") : null;
}

/* =====================================================================
 * LedgerDO — SQLite Durable Object holding the payment ledger,
 * entitlements, credit reservations, rate limits and migration log.
 *
 * One global instance (see ledgerStub) = single writer for all money
 * state. Every op runs synchronously against ctx.storage.sql with no
 * awaits in between, so ops cannot interleave mid-mutation; where the
 * runtime offers ctx.storage.transactionSync we additionally wrap
 * each mutating op in a real SQLite transaction for crash atomicity.
 * (Defensive: transactionSync is the documented transaction API for
 * SQLite-backed DOs — BEGIN/COMMIT via sql.exec is not supported —
 * but if it is ever absent, synchronous single-threaded execution
 * still serialises ops; only crash-atomicity would degrade.)
 *
 * Reachable only via the internal stub protocol: POST /op {op, ...}.
 * ===================================================================== */
export class LedgerDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx && ctx.storage ? ctx.storage.sql : null;
    if (this.sql) this.initSchema();
  }

  initSchema() {
    const statements = [
      `CREATE TABLE IF NOT EXISTS payments (
         charge_id TEXT PRIMARY KEY,
         user_id INTEGER,
         plan TEXT,
         stars INTEGER,
         currency TEXT,
         status TEXT NOT NULL,
         created_at INTEGER NOT NULL
       )`,
      `CREATE TABLE IF NOT EXISTS entitlements (
         user_id INTEGER NOT NULL,
         plan TEXT NOT NULL,
         credits INTEGER,
         expires_at INTEGER NOT NULL,
         updated_at INTEGER NOT NULL,
         PRIMARY KEY (user_id, plan)
       )`,
      `CREATE TABLE IF NOT EXISTS reservations (
         id TEXT PRIMARY KEY,
         user_id INTEGER NOT NULL,
         kind TEXT NOT NULL,
         status TEXT NOT NULL,
         created_at INTEGER NOT NULL,
         expires_at INTEGER NOT NULL,
         via TEXT NOT NULL
       )`,
      `CREATE TABLE IF NOT EXISTS rate_limits (
         key TEXT NOT NULL,
         window_start INTEGER NOT NULL,
         count INTEGER NOT NULL,
         PRIMARY KEY (key, window_start)
       )`,
      `CREATE TABLE IF NOT EXISTS migration_log (
         id TEXT PRIMARY KEY,
         applied_at INTEGER NOT NULL,
         detail TEXT
       )`,
      `CREATE INDEX IF NOT EXISTS idx_payments_user ON payments (user_id)`,
      `CREATE INDEX IF NOT EXISTS idx_reservations_status
         ON reservations (status, expires_at)`,
    ];
    for (const stmt of statements) this.sql.exec(stmt);
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/op") {
      return doJson({ ok: false, error: "not_found" }, 404);
    }
    let body;
    try {
      body = await request.json();
    } catch {
      return doJson({ ok: false, error: "invalid_json" }, 400);
    }
    if (!this.sql) {
      return doJson({ ok: false, error: "sql_unavailable" }, 500);
    }
    try {
      // Dispatch is fully synchronous from here: no await between
      // reading state and writing it, so ops are serialised.
      return doJson(this.dispatch(body || {}));
    } catch (err) {
      console.error("LedgerDO op failed", body && body.op,
        err && err.stack ? err.stack : err);
      return doJson({ ok: false, error: "internal_error" }, 500);
    }
  }

  dispatch(body) {
    switch (body.op) {
      case "health": return this.opHealth();
      case "record_payment": return this.withTx(() => this.opRecordPayment(body));
      case "record_invalid_payment": return this.withTx(() => this.opRecordInvalidPayment(body));
      case "get_entitlement": return this.withTx(() => this.opGetEntitlement(body));
      case "reserve": return this.withTx(() => this.opReserve(body));
      case "commit_reservation": return this.withTx(() => this.opCommitReservation(body));
      case "release_reservation": return this.withTx(() => this.opReleaseReservation(body));
      case "consume": return this.withTx(() => this.opConsume(body));
      case "rate_limit": return this.withTx(() => this.opRateLimit(body));
      case "migrate_record": return this.withTx(() => this.opMigrateRecord(body));
      case "reconcile": return this.withTx(() => this.opReconcile());
      case "stats": return this.withTx(() => this.opStats());
      default: return { ok: false, error: "unknown_op" };
    }
  }

  withTx(fn) {
    const storage = this.ctx && this.ctx.storage;
    if (storage && typeof storage.transactionSync === "function") {
      let result;
      storage.transactionSync(() => { result = fn(); });
      return result;
    }
    return fn();
  }

  /* ---------- row helpers ---------- */
  rows(query, ...bindings) {
    return this.sql.exec(query, ...bindings).toArray();
  }
  one(query, ...bindings) {
    const r = this.rows(query, ...bindings);
    return r.length ? r[0] : null;
  }

  entitlementRows(userId) {
    return this.rows(
      "SELECT plan, credits, expires_at, updated_at FROM entitlements WHERE user_id = ?",
      userId);
  }

  // Client-facing entitlement view: never exposes charge ids or
  // payment metadata. Null when the user has no rows at all (matches
  // the pre-Phase-2 KV behaviour).
  entitlementView(userId, now = Date.now()) {
    const rows = this.entitlementRows(userId);
    if (!rows.length) return null;
    const plans = {};
    for (const row of rows) {
      const plan = PLANS[row.plan];
      plans[row.plan] = {
        kind: plan ? plan.kind : (row.credits === null ? "pass" : "credit"),
        credits: row.credits,
        expires_at: row.expires_at,
        updated_at: row.updated_at,
        active: Boolean(row.expires_at > now &&
          (row.credits === null || row.credits > 0)),
      };
    }
    return { plans };
  }

  upsertEntitlement(userId, planId, credits, expiresAt, now) {
    this.sql.exec(
      `INSERT INTO entitlements (user_id, plan, credits, expires_at, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(user_id, plan) DO UPDATE SET
         credits = excluded.credits,
         expires_at = excluded.expires_at,
         updated_at = excluded.updated_at`,
      userId, planId, credits, expiresAt, now);
  }

  // Refund credit reservations whose hold expired without a commit
  // (worker died mid-lookup, release call lost, ...). Lazy: run at
  // the start of every op that touches credits.
  sweepExpiredReservations(now) {
    const expired = this.rows(
      `SELECT id, user_id, kind, via FROM reservations
       WHERE status = 'reserved' AND expires_at <= ?`, now);
    for (const r of expired) {
      this.sql.exec(
        "UPDATE reservations SET status = 'expired' WHERE id = ?", r.id);
      if (r.via === "credit") this.refundCredit(r.user_id, r.kind, now);
    }
    return expired.length;
  }

  refundCredit(userId, kind, now) {
    const row = this.one(
      "SELECT credits FROM entitlements WHERE user_id = ? AND plan = ?",
      userId, kind);
    if (!row || row.credits === null) return;
    this.sql.exec(
      `UPDATE entitlements SET credits = credits + 1, updated_at = ?
       WHERE user_id = ? AND plan = ?`, now, userId, kind);
  }

  /* ---------- ops ---------- */

  opHealth() {
    this.one("SELECT 1 AS ok");
    return { ok: true, now: Date.now() };
  }

  opRecordPayment(body) {
    const now = Date.now();
    const userId = validUserId(body.user_id);
    const planId = typeof body.plan === "string" ? body.plan : "";
    const plan = PLANS[planId];
    const chargeId = typeof body.charge_id === "string" && body.charge_id
      ? body.charge_id.slice(0, 256) : null;
    if (!userId || !plan || !chargeId ||
        body.currency !== "XTR" || body.stars !== plan.stars) {
      return { ok: false, error: "invalid_payment" };
    }

    const existing = this.one(
      "SELECT user_id, plan, status FROM payments WHERE charge_id = ?", chargeId);
    if (existing) {
      if (existing.user_id === userId && existing.plan === planId &&
          (existing.status === "credited" || existing.status === "migrated")) {
        // Webhook redelivery — already credited, do not credit twice.
        const row = this.one(
          "SELECT expires_at FROM entitlements WHERE user_id = ? AND plan = ?",
          userId, planId);
        return {
          ok: true, duplicate: true,
          expires_at: row ? row.expires_at : now,
          entitlement: this.entitlementView(userId, now),
        };
      }
      return { ok: false, error: "charge_conflict" };
    }

    this.sweepExpiredReservations(now);
    const current = this.one(
      "SELECT credits, expires_at FROM entitlements WHERE user_id = ? AND plan = ?",
      userId, planId);
    const stillValid = Boolean(current && current.expires_at > now);
    let expiresAt;
    if (plan.kind === "pass") {
      // Extend from the later of now / current expiry so renewals stack.
      expiresAt = Math.max(now, stillValid ? current.expires_at : 0) + plan.validMs;
      this.upsertEntitlement(userId, planId, null, expiresAt, now);
    } else {
      expiresAt = Math.max(now + plan.validMs, stillValid ? current.expires_at : 0);
      const credits = (stillValid ? current.credits || 0 : 0) + plan.credits;
      this.upsertEntitlement(userId, planId, credits, expiresAt, now);
    }
    this.sql.exec(
      `INSERT INTO payments (charge_id, user_id, plan, stars, currency, status, created_at)
       VALUES (?, ?, ?, ?, ?, 'credited', ?)`,
      chargeId, userId, planId, body.stars, body.currency, now);

    return {
      ok: true, duplicate: false, expires_at: expiresAt,
      entitlement: this.entitlementView(userId, now),
    };
  }

  opRecordInvalidPayment(body) {
    const now = Date.now();
    const chargeId = typeof body.charge_id === "string" && body.charge_id
      ? body.charge_id.slice(0, 256) : null;
    if (!chargeId) return { ok: false, error: "invalid_charge_id" };
    const existing = this.one(
      "SELECT status FROM payments WHERE charge_id = ?", chargeId);
    if (existing) {
      return { ok: true, duplicate: true, existing_status: existing.status };
    }
    this.sql.exec(
      `INSERT INTO payments (charge_id, user_id, plan, stars, currency, status, created_at)
       VALUES (?, ?, NULL, ?, ?, 'invalid_payload', ?)`,
      chargeId,
      validUserId(body.user_id),
      Number.isSafeInteger(body.stars) ? body.stars : null,
      typeof body.currency === "string" ? body.currency.slice(0, 8) : null,
      now);
    return { ok: true, duplicate: false, existing_status: "invalid_payload" };
  }

  opGetEntitlement(body) {
    const userId = validUserId(body.user_id);
    if (!userId) return { ok: false, error: "invalid_user_id" };
    const now = Date.now();
    this.sweepExpiredReservations(now);
    const entitlement = this.entitlementView(userId, now);
    return { ok: true, exists: entitlement !== null, entitlement };
  }

  // Shared reserve logic. Credit reservations decrement immediately;
  // release/expiry refunds. Day-pass reservations hold nothing.
  reserveLocked(userId, kind, now, initialStatus) {
    const pass = this.one(
      "SELECT expires_at FROM entitlements WHERE user_id = ? AND plan = 'daypass'",
      userId);
    let via = null;
    if (pass && pass.expires_at > now) {
      via = "daypass";
    } else {
      const credit = this.one(
        "SELECT credits, expires_at FROM entitlements WHERE user_id = ? AND plan = ?",
        userId, kind);
      if (credit && credit.expires_at > now && credit.credits > 0) {
        this.sql.exec(
          `UPDATE entitlements SET credits = credits - 1, updated_at = ?
           WHERE user_id = ? AND plan = ?`, now, userId, kind);
        via = "credit";
      }
    }
    if (!via) return null;
    const id = crypto.randomUUID();
    this.sql.exec(
      `INSERT INTO reservations (id, user_id, kind, status, created_at, expires_at, via)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      id, userId, kind, initialStatus, now, now + RESERVATION_TTL_MS, via);
    return { reservation_id: id, via };
  }

  opReserve(body) {
    const userId = validUserId(body.user_id);
    const kind = body.kind === "pro" || body.kind === "bulk" ? body.kind : null;
    if (!userId || !kind) return { ok: false, error: "invalid_reserve" };
    const now = Date.now();
    this.sweepExpiredReservations(now);
    const held = this.reserveLocked(userId, kind, now, "reserved");
    const entitlement = this.entitlementView(userId, now);
    if (!held) return { ok: false, error: "no_credit", kind, entitlement };
    return {
      ok: true,
      reservation_id: held.reservation_id,
      via: held.via,
      expires_at: now + RESERVATION_TTL_MS,
      entitlement,
    };
  }

  opCommitReservation(body) {
    const now = Date.now();
    this.sweepExpiredReservations(now);
    const id = typeof body.reservation_id === "string" ? body.reservation_id : "";
    const r = this.one(
      "SELECT user_id, status FROM reservations WHERE id = ?", id);
    if (!r) return { ok: false, error: "reservation_not_found" };
    if (r.status === "committed") {
      return { ok: true, duplicate: true, entitlement: this.entitlementView(r.user_id, now) };
    }
    if (r.status !== "reserved") {
      return { ok: false, error: "reservation_not_active", status: r.status,
        entitlement: this.entitlementView(r.user_id, now) };
    }
    this.sql.exec(
      "UPDATE reservations SET status = 'committed' WHERE id = ?", id);
    return { ok: true, duplicate: false, entitlement: this.entitlementView(r.user_id, now) };
  }

  opReleaseReservation(body) {
    const now = Date.now();
    this.sweepExpiredReservations(now); // may expire (and refund) this one
    const id = typeof body.reservation_id === "string" ? body.reservation_id : "";
    const r = this.one(
      "SELECT user_id, kind, status, via FROM reservations WHERE id = ?", id);
    if (!r) return { ok: false, error: "reservation_not_found" };
    if (r.status === "released" || r.status === "expired") {
      return { ok: true, duplicate: true, credit_released: r.via === "credit",
        entitlement: this.entitlementView(r.user_id, now) };
    }
    if (r.status !== "reserved") {
      return { ok: false, error: "reservation_not_active", status: r.status,
        entitlement: this.entitlementView(r.user_id, now) };
    }
    this.sql.exec(
      "UPDATE reservations SET status = 'released' WHERE id = ?", id);
    if (r.via === "credit") this.refundCredit(r.user_id, r.kind, now);
    return { ok: true, duplicate: false, credit_released: r.via === "credit",
      entitlement: this.entitlementView(r.user_id, now) };
  }

  // Legacy /consume: atomic reserve+commit in one op.
  opConsume(body) {
    const userId = validUserId(body.user_id);
    const kind = body.kind === "pro" || body.kind === "bulk" ? body.kind : null;
    if (!userId || !kind) return { ok: false, error: "invalid_consume" };
    const now = Date.now();
    this.sweepExpiredReservations(now);
    const held = this.reserveLocked(userId, kind, now, "committed");
    const entitlement = this.entitlementView(userId, now);
    if (!held) return { ok: false, error: "no_credit", kind, entitlement };
    return { ok: true, via: held.via, reservation_id: held.reservation_id, entitlement };
  }

  opRateLimit(body) {
    const now = Date.now();
    const key = typeof body.key === "string" && body.key ? body.key.slice(0, 128) : null;
    const max = Number.isSafeInteger(body.max) && body.max > 0 ? body.max : null;
    const windowMs = Number.isSafeInteger(body.window_ms) && body.window_ms > 0
      ? body.window_ms : 60_000;
    if (!key || !max) return { ok: false, error: "invalid_rate_limit" };
    const windowStart = Math.floor(now / windowMs) * windowMs;
    this.sql.exec(
      `INSERT INTO rate_limits (key, window_start, count) VALUES (?, ?, 1)
       ON CONFLICT(key, window_start) DO UPDATE SET count = count + 1`,
      key, windowStart);
    const row = this.one(
      "SELECT count FROM rate_limits WHERE key = ? AND window_start = ?",
      key, windowStart);
    // Opportunistic cleanup of stale windows (table stays tiny).
    this.sql.exec(
      "DELETE FROM rate_limits WHERE window_start < ?", now - 3_600_000);
    const count = row ? row.count : 1;
    return {
      ok: true,
      allowed: count <= max,
      count,
      retry_after_ms: count <= max ? 0 : windowStart + windowMs - now,
    };
  }

  /* Import a legacy KV record exactly once. Entitlement balances are
   * imported only on the first migration for the user (guarded by the
   * kv-user marker inside this transaction, so racing isolates cannot
   * double-credit); each processed charge gets its own marker and a
   * 'migrated' ledger row so a later webhook redelivery of an old
   * charge is recognised as a duplicate. Note: if the old KV-only
   * worker somehow keeps writing after first migration, those later
   * KV writes are not re-imported — cutover assumes KV writes stop.
   */
  opMigrateRecord(body) {
    const now = Date.now();
    const userId = validUserId(body.user_id);
    const record = body.record && typeof body.record === "object" ? body.record : null;
    if (!userId || !record) return { ok: false, error: "invalid_migration" };

    const plans = record.plans && typeof record.plans === "object" ? record.plans : {};
    const charges = Array.isArray(record.processed_charges)
      ? record.processed_charges.filter((c) => typeof c === "string" && c).slice(-500)
      : [];
    const last = record.last_payment && typeof record.last_payment === "object"
      ? record.last_payment : null;
    const lastCharge = last && typeof last.telegram_payment_charge_id === "string"
      ? last.telegram_payment_charge_id : null;
    if (lastCharge && !charges.includes(lastCharge)) charges.push(lastCharge);

    const importablePlans = Object.entries(plans).filter(([planId, p]) =>
      PLANS[planId] && p && typeof p === "object" &&
      Number.isFinite(Number(p.expires_at)));
    if (!importablePlans.length && !charges.length) {
      return { ok: true, migrated: false, charges_imported: 0, plans_imported: 0,
        entitlement: this.entitlementView(userId, now) };
    }

    const userMarker = `kv-user:${userId}`;
    const already = this.one(
      "SELECT id FROM migration_log WHERE id = ?", userMarker);
    let plansImported = 0;
    if (!already) {
      this.sweepExpiredReservations(now);
      for (const [planId, p] of importablePlans) {
        const plan = PLANS[planId];
        const kvExpiry = Number(p.expires_at);
        const current = this.one(
          "SELECT credits, expires_at FROM entitlements WHERE user_id = ? AND plan = ?",
          userId, planId);
        if (plan.kind === "pass") {
          const expiresAt = Math.max(kvExpiry, current ? current.expires_at : 0);
          this.upsertEntitlement(userId, planId, null, expiresAt, now);
        } else {
          const kvCredits = Number.isSafeInteger(p.credits) && p.credits > 0
            ? Math.min(p.credits, 10_000) : 0;
          // KV credits predate the DO, so any DO balance is from newer
          // purchases: sum them, keep the furthest expiry.
          const credits = kvCredits + (current && current.credits ? current.credits : 0);
          const expiresAt = Math.max(kvExpiry, current ? current.expires_at : 0);
          this.upsertEntitlement(userId, planId, credits, expiresAt, now);
        }
        plansImported += 1;
      }
      this.sql.exec(
        "INSERT INTO migration_log (id, applied_at, detail) VALUES (?, ?, ?)",
        userMarker, now, `plans:${plansImported}`);
    }

    let chargesImported = 0;
    for (const chargeId of charges) {
      const marker = `kv-charge:${userId}:${chargeId}`;
      if (this.one("SELECT id FROM migration_log WHERE id = ?", marker)) continue;
      const isLast = chargeId === lastCharge;
      const planId = isLast && PLANS[last.plan] ? last.plan : null;
      const inserted = this.one(
        "SELECT charge_id FROM payments WHERE charge_id = ?", chargeId);
      if (!inserted) {
        this.sql.exec(
          `INSERT INTO payments (charge_id, user_id, plan, stars, currency, status, created_at)
           VALUES (?, ?, ?, ?, ?, 'migrated', ?)`,
          chargeId, userId, planId,
          isLast && Number.isSafeInteger(last.stars) ? last.stars : null,
          isLast && typeof last.currency === "string" ? last.currency.slice(0, 8) : null,
          isLast && Number.isFinite(Number(last.at)) ? Number(last.at) : now);
        chargesImported += 1;
      }
      this.sql.exec(
        "INSERT INTO migration_log (id, applied_at, detail) VALUES (?, ?, ?)",
        marker, now, "kv_charge");
    }

    return {
      ok: true,
      migrated: !already,
      charges_imported: chargesImported,
      plans_imported: plansImported,
      entitlement: this.entitlementView(userId, now),
    };
  }

  opReconcile() {
    const now = Date.now();
    this.sweepExpiredReservations(now);
    const counts = this.ledgerCounts(now);
    const mismatches = [];

    // Credited/migrated payments with no entitlement row to show for it.
    for (const r of this.rows(
      `SELECT p.user_id AS user_id, p.plan AS plan, COUNT(*) AS n
       FROM payments p
       LEFT JOIN entitlements e
         ON e.user_id = p.user_id AND e.plan = p.plan
       WHERE p.status IN ('credited', 'migrated')
         AND p.plan IS NOT NULL AND e.user_id IS NULL
       GROUP BY p.user_id, p.plan LIMIT 50`)) {
      mismatches.push({ type: "payment_without_entitlement",
        user_id: r.user_id, plan: r.plan, payments: r.n });
    }
    // Entitlement rows with no payment and no migration marker.
    for (const r of this.rows(
      `SELECT e.user_id AS user_id, e.plan AS plan
       FROM entitlements e
       WHERE NOT EXISTS (
         SELECT 1 FROM payments p
         WHERE p.user_id = e.user_id AND p.plan = e.plan
           AND p.status IN ('credited', 'migrated'))
       AND NOT EXISTS (
         SELECT 1 FROM migration_log m WHERE m.id = 'kv-user:' || e.user_id)
       LIMIT 50`)) {
      mismatches.push({ type: "entitlement_without_payment",
        user_id: r.user_id, plan: r.plan });
    }
    for (const r of this.rows(
      `SELECT user_id, plan, credits FROM entitlements
       WHERE credits < 0
          OR (plan = 'daypass' AND credits IS NOT NULL)
          OR (plan IN ('pro', 'bulk') AND credits IS NULL)
       LIMIT 50`)) {
      mismatches.push({ type: "invalid_credits",
        user_id: r.user_id, plan: r.plan, credits: r.credits });
    }
    const invalid = this.one(
      "SELECT COUNT(*) AS n FROM payments WHERE status = 'invalid_payload'");
    if (invalid && invalid.n > 0) {
      mismatches.push({ type: "invalid_payload_payments", payments: invalid.n });
    }

    return { ok: true, counts, mismatches: mismatches.slice(0, 50) };
  }

  ledgerCounts(now) {
    const byStatus = (table) => Object.fromEntries(
      this.rows(`SELECT status, COUNT(*) AS n FROM ${table} GROUP BY status`)
        .map((r) => [r.status, r.n]));
    const outstanding = Object.fromEntries(
      this.rows(
        `SELECT plan, COALESCE(SUM(credits), 0) AS credits, COUNT(*) AS users
         FROM entitlements WHERE expires_at > ? GROUP BY plan`, now)
        .map((r) => [r.plan, { credits: r.credits, users: r.users }]));
    const scalar = (q, ...b) => {
      const r = this.one(q, ...b);
      return r ? r.n : 0;
    };
    return {
      payments_by_status: byStatus("payments"),
      payments_total: scalar("SELECT COUNT(*) AS n FROM payments"),
      stars_credited: scalar(
        `SELECT COALESCE(SUM(stars), 0) AS n FROM payments
         WHERE status IN ('credited', 'migrated')`),
      entitlement_rows: scalar("SELECT COUNT(*) AS n FROM entitlements"),
      users_with_entitlements: scalar(
        "SELECT COUNT(DISTINCT user_id) AS n FROM entitlements"),
      active_daypasses: scalar(
        `SELECT COUNT(*) AS n FROM entitlements
         WHERE plan = 'daypass' AND expires_at > ?`, now),
      outstanding_credits: outstanding,
      reservations_by_status: byStatus("reservations"),
      migration_markers: scalar("SELECT COUNT(*) AS n FROM migration_log"),
    };
  }

  opStats() {
    const now = Date.now();
    this.sweepExpiredReservations(now);
    return { ok: true, stats: this.ledgerCounts(now) };
  }
}

function doJson(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

function validUserId(value) {
  const n = Number(value);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

/* ---------------- payload validation ---------------- */

function validatePayload(payload, { currency, totalAmount, payerId }) {
  let data;
  try {
    data = JSON.parse(payload || "");
  } catch {
    return { ok: false, reason: "payload_not_json" };
  }
  if (!data || typeof data !== "object") return { ok: false, reason: "payload_not_json" };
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

/* ---------------- IP / host validation ---------------- */

function isValidIPv4(ip) {
  if (typeof ip !== "string") return false;
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) =>
    /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
}

function isValidIPv6(ip) {
  if (typeof ip !== "string" || !ip.includes(":") || ip.includes("%")) return false;
  let rest = ip;
  // Embedded IPv4 tail, e.g. ::ffff:192.0.2.1 counts as two groups.
  let embeddedGroups = 0;
  if (rest.includes(".")) {
    const idx = rest.lastIndexOf(":");
    if (idx < 0 || !isValidIPv4(rest.slice(idx + 1))) return false;
    rest = rest.slice(0, idx + 1) + "0";
    embeddedGroups = 1; // placeholder group + v4 tail = 2 groups total
  }
  const halves = rest.split("::");
  if (halves.length > 2) return false;
  const groupsOf = (s) => (s === "" ? [] : s.split(":"));
  const left = groupsOf(halves[0]);
  const right = halves.length === 2 ? groupsOf(halves[1]) : null;
  const all = right === null ? left : [...left, ...right];
  if (!all.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  const total = all.length + embeddedGroups;
  // "::" must compress at least one group; without it, exactly 8.
  return right === null ? total === 8 : total < 8;
}

function isValidIP(ip) {
  return isValidIPv4(ip) || isValidIPv6(ip);
}

// Sanitise one bulk entry: strip scheme, credentials, path/query and
// port; reject empty/overlong/non-hostname input. Returns the bare
// hostname or IP literal, or null. (Ported from the frontend parser,
// with stricter validation since this now runs server-side.)
function parseHost(line) {
  if (typeof line !== "string") return null;
  let s = line.trim();
  if (!s || s.length > 512) return null;
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, ""); // scheme
  const authority = s.split(/[/?#]/)[0]; // path / query / fragment
  s = authority.includes("@") ? authority.split("@").pop() : authority; // creds
  if (!s) return null;
  if (s.startsWith("[")) { // [ipv6]:port
    const end = s.indexOf("]");
    if (end <= 0) return null;
    const ip = s.slice(1, end);
    const rest = s.slice(end + 1);
    if (rest && !/^:\d{1,5}$/.test(rest)) return null;
    return isValidIPv6(ip) ? ip.toLowerCase() : null;
  }
  const parts = s.split(":");
  if (parts.length > 2) { // bare IPv6
    return isValidIPv6(s) ? s.toLowerCase() : null;
  }
  if (parts.length === 2) {
    if (!/^\d{1,5}$/.test(parts[1]) || Number(parts[1]) > 65535) return null;
    s = parts[0];
  }
  s = s.replace(/\.$/, "").toLowerCase();
  if (!s || s.length > 253) return null;
  if (isValidIPv4(s)) return s;
  if (/^[\d.]+$/.test(s)) return null; // looks like a broken IPv4
  if (s === "localhost" || /\.(local|internal|lan|home)$/.test(s)) return null;
  const labels = s.split(".");
  if (labels.length < 2) return null;
  const labelOk = labels.every((l) =>
    l.length >= 1 && l.length <= 63 &&
    /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l));
  if (!labelOk) return null;
  if (/^\d+$/.test(labels[labels.length - 1])) return null; // numeric TLD
  return s;
}

/* ---------------- server-side lookups ----------------
 * The IP/hostname is validated before it reaches a URL, and only ever
 * sent to the fixed provider hosts below (no user-controlled fetch
 * target). Responses are time- and size-capped.
 */
async function fetchJsonCapped(url, timeoutMs) {
  const res = await fetch(url, {
    signal: AbortSignal.timeout(timeoutMs),
    headers: { Accept: "application/json" },
  });
  if (!res.ok) throw new Error("HTTP " + res.status);
  const text = await readBodyCapped(res, LOOKUP_MAX_BYTES);
  return JSON.parse(text);
}

async function readBodyCapped(res, maxBytes) {
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* already closed */ }
        throw new Error("response_too_large");
      }
      chunks.push(value);
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) { merged.set(c, offset); offset += c.byteLength; }
    return new TextDecoder().decode(merged);
  }
  const text = await res.text();
  if (text.length > maxBytes) throw new Error("response_too_large");
  return text;
}

// Normalise ipwho.is / ipapi.co into one shape (same as the frontend).
async function lookupIP(ip, budgetMs = LOOKUP_TIMEOUT_MS * 2) {
  const deadline = Date.now() + budgetMs;
  const attemptTimeout = () =>
    Math.max(1, Math.min(LOOKUP_TIMEOUT_MS, deadline - Date.now()));
  try {
    const d = await fetchJsonCapped(
      "https://ipwho.is/" + encodeURIComponent(ip), attemptTimeout());
    if (d && d.success !== false && d.ip) {
      return {
        ip: isValidIP(d.ip) ? d.ip : ip,
        city: strOrEmpty(d.city), region: strOrEmpty(d.region),
        country: strOrEmpty(d.country), countryCode: strOrEmpty(d.country_code),
        isp: strOrEmpty(d.connection && (d.connection.isp || d.connection.org)),
        org: strOrEmpty(d.connection && d.connection.org),
        connType: strOrEmpty(d.connection && d.connection.type),
        timezone: strOrEmpty(d.timezone && d.timezone.id),
        security: d.security && typeof d.security === "object" ? d.security : null,
      };
    }
    throw new Error("lookup failed");
  } catch (err) {
    if (Date.now() >= deadline) throw err;
    const d = await fetchJsonCapped(
      "https://ipapi.co/" + encodeURIComponent(ip) + "/json/", attemptTimeout());
    if (d && !d.error && d.ip) {
      return {
        ip: isValidIP(d.ip) ? d.ip : ip,
        city: strOrEmpty(d.city), region: strOrEmpty(d.region),
        country: strOrEmpty(d.country_name), countryCode: strOrEmpty(d.country_code),
        isp: strOrEmpty(d.org), org: strOrEmpty(d.org),
        connType: "", timezone: strOrEmpty(d.timezone), security: null,
      };
    }
    throw new Error("lookup failed");
  }
}

async function resolveHost(host, budgetMs = BULK_ITEM_TIMEOUT_MS) {
  if (isValidIP(host)) return host;
  const deadline = Date.now() + budgetMs;
  for (const [type, rrtype] of [["A", 1], ["AAAA", 28]]) {
    const timeout = Math.max(1, Math.min(4_000, deadline - Date.now()));
    const d = await fetchJsonCapped(
      "https://dns.google/resolve?name=" + encodeURIComponent(host) +
        "&type=" + type,
      timeout);
    const answers = Array.isArray(d && d.Answer) ? d.Answer : [];
    const ans = answers.find((a) => a && a.type === rrtype && isValidIP(a.data));
    if (ans) return ans.data;
    if (Date.now() >= deadline) break;
  }
  throw new Error("dns_resolution_failed");
}

async function mapWithConcurrency(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

function strOrEmpty(v) {
  return typeof v === "string" ? v.slice(0, 200) : "";
}

/* ---------------- scoring (ported from site/index.html) ---------------- */
const HOSTING_WORDS = /hosting|datacenter|data center|cloud|server|vps|vpn|proxy|colo|digitalocean|amazon|google cloud|microsoft azure|ovh|hetzner|linode|vultr|m247|datacamp/i;
const MOBILE_WORDS = /mobile|wireless|cellular|telecom|mtn|vodafone|orange|t-mobile|verizon|at&t/i;

function classify(info) {
  const sec = info.security || {};
  const hay = (info.isp + " " + info.org + " " + info.connType);
  if (sec.hosting || /hosting|datacenter/i.test(info.connType) || HOSTING_WORDS.test(hay))
    return "datacenter";
  if (/mobile/i.test(info.connType) || MOBILE_WORDS.test(hay)) return "mobile";
  if (/residential|isp|cable|dsl|fiber/i.test(info.connType)) return "residential";
  return "unknown";
}

function scoreInfo(info, extra) {
  extra = extra || {};
  let score = 100;
  const signals = [], fixes = [];
  const sec = info.security || {};
  const kind = classify(info);

  if (sec.proxy || sec.vpn || sec.tor || sec.anonymous) {
    score -= 45;
    signals.push(["bad", "Known proxy / VPN range",
      "Databases already tag this IP as " +
      [sec.vpn && "VPN", sec.proxy && "proxy", sec.tor && "Tor", sec.anonymous && "anonymous"]
        .filter(Boolean).join("/") + " traffic."]);
    fixes.push("Use a cleaner IP that isn't in known proxy/VPN ranges — sticky residential IPs score best.");
  } else if (info.security) {
    signals.push(["good", "Not in known proxy/VPN ranges",
      "Public databases don't flag this IP as proxy or VPN traffic."]);
  } else {
    signals.push(["warn", "Proxy/VPN flags unavailable",
      "The backup database doesn't publish proxy flags, so this signal couldn't be checked."]);
  }

  if (kind === "datacenter") {
    score -= 35;
    signals.push(["bad", "Datacenter IP",
      (info.isp || "Hosting range") + " — hosting ranges are the first thing anti-fraud checks reject."]);
    fixes.push("Switch to a residential or mobile IP. Datacenter IPs get blocked even when the country is right.");
  } else if (kind === "residential") {
    signals.push(["good", "Residential IP", "Looks like a home connection (" + (info.isp || "ISP") + ") — the cleanest type."]);
  } else if (kind === "mobile") {
    score -= 5;
    signals.push(["good", "Mobile IP", "Carrier IP (" + (info.isp || "mobile network") + ") — usually trusted, but shared by many users."]);
  } else {
    score -= 10;
    signals.push(["warn", "Connection type unclear",
      "Couldn't confirm residential vs datacenter for " + (info.isp || "this ISP") + "."]);
  }

  if (extra.deviceTz && info.timezone) {
    if (extra.deviceTz === info.timezone) {
      signals.push(["good", "Timezone matches", "Device and IP both say " + info.timezone + "."]);
    } else {
      score -= 15;
      signals.push(["warn", "Timezone mismatch",
        "Device: " + extra.deviceTz + " · IP: " + info.timezone +
        (extra.lang ? " · Language: " + extra.lang : "")]);
      fixes.push("Set your device timezone to match the IP's location (" + info.timezone + ") before sensitive logins or purchases.");
    }
  }

  if (extra.ipv6Checked) {
    if (!extra.ipv6) {
      signals.push(["good", "No IPv6 exit detected",
        "Only IPv4 answered. If your real connection has IPv6, make sure the proxy covers it too."]);
    } else if (extra.ipv6Country && info.countryCode && extra.ipv6Country !== info.countryCode) {
      score -= 20;
      signals.push(["bad", "IPv6 leak",
        "Your IPv6 exit (" + extra.ipv6 + ") is in a different country than your IPv4 exit."]);
      fixes.push("Disable IPv6 or route it through the same proxy — a mismatched IPv6 exit gives you away.");
    } else {
      signals.push(["good", "IPv6 consistent", "IPv6 exit matches your IPv4 country."]);
    }
  }

  if (extra.webrtcChecked) {
    if (extra.webrtcLeak) {
      score -= 25;
      signals.push(["bad", "WebRTC exposed another IP",
        "WebRTC revealed " + extra.webrtcLeak + ", which isn't your exit IP."]);
      fixes.push("Disable WebRTC in your browser (or use an extension) so calls can't leak your real IP.");
    } else {
      signals.push(["good", "No WebRTC leak", "WebRTC didn't reveal any IP besides your exit."]);
    }
  }

  if (!fixes.length) fixes.push("Nothing to fix — this IP looks clean. Keep the same sticky session; don't rotate.");
  return { score: Math.max(0, Math.min(100, Math.round(score))), signals, fixes, kind };
}

/* ---------------- generic helpers ---------------- */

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
    "Access-Control-Allow-Headers": "Content-Type, X-Admin-Secret",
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
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function firstString(...values) {
  for (const v of values) {
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return null;
}

// Returns the string, "" when absent, or false when present-but-invalid.
function optionalString(value, maxLen) {
  if (value == null) return "";
  if (typeof value !== "string" || value.length > maxLen) return false;
  return value.trim();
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

async function readJsonBody(request, maxBytes = 16_384) {
  const len = Number(request.headers.get("Content-Length") || 0);
  if (len > maxBytes) return null;
  try {
    const text = await request.text();
    if (new TextEncoder().encode(text).length > maxBytes) return null;
    const body = JSON.parse(text);
    return body && typeof body === "object" ? body : null;
  } catch { return null; }
}

// Internals exported for local tests; harmless in the Worker runtime.
export const __test = {
  PLANS,
  validatePayload,
  validateInitData,
  scoreInfo,
  classify,
  parseHost,
  isValidIP,
  isValidIPv4,
  isValidIPv6,
  timingSafeEqual,
  RESERVATION_TTL_MS,
};
