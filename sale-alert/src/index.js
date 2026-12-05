// MarkPix Satış Bildirimi — App Store Server Notifications V2 (+ Google Play RTDN) → e-posta.
// Rotalar: POST /asn/<HOOK_TOKEN> (Apple) · POST /play/<PLAY_HOOK_TOKEN> (Play Pub/Sub push, bkz play.js)
// Apple her satın alma/yenileme/iptal olayında bu worker'a imzalı JSON POST'lar;
// worker payload'ı çözer ve Email Routing üzerinden Gmail'e özet mail atar.
// Güvenlik: URL'deki gizli token (HOOK_TOKEN secret) + JWS imza zinciri (Apple Root CA - G3'e
// sabitlenmiş, bkz apple_jws.js) — dış signedPayload VE iç signedTransactionInfo/signedRenewalInfo
// ayrı ayrı doğrulanır + bundleId + signedDate ≤ 7 gün (Apple tekrar penceresi) + notificationUUID tekrar elemesi.
// Doğrulama başarısızsa 200 döneriz (Apple boşuna tekrar denemesin) ama mail ATILMAZ; sebep loglanır.

import { EmailMessage } from "cloudflare:email";
import { handlePlay } from "./play.js";
import { verifyAppleJWS } from "./apple_jws.js";

const BUNDLE_ID = "com.markpix.app";
const FROM = "satis@getmarkpix.com";
const TO = "oguzhan.tanriverdi9@gmail.com";

// Apple başarısız teslimi 1, 12, 24, 48, 72 saat arayla 5 kez daha dener (aynı signedPayload,
// aynı signedDate) → toplam ~157 sa. Pencere 24 sa olsaydı mail hatası sonrası 48/72 sa'lik
// tekrarlar "eski" diye düşerdi. Tekrar oynatma zaten gizli URL + notificationUUID elemesiyle sınırlı.
const MAX_AGE_MS = 7 * 24 * 3600_000;
const FUTURE_SKEW_MS = 5 * 60_000;

// notificationUUID → zaman (ms). En iyi çaba: isolate içi (workers.dev'de Cache API çalışmıyor,
// KV yok). İşlenirken gelen kopyayı da eler; mail başarısız olursa silinir ki Apple'ın tekrarı geçsin.
const seen = new Map();
function seenBefore(id) {
  const now = Date.now();
  if (seen.size > 500) for (const [k, t] of seen) if (now - t > MAX_AGE_MS) seen.delete(k);
  const t = seen.get(id);
  return t !== undefined && now - t <= MAX_AGE_MS;
}

const ignore = (reason) => {
  console.log("asn rejected:", reason);
  return new Response("ignored", { status: 200 });
};

// RFC 2047: emoji/Türkçe karakterli konu satırı için base64 kodlama
function encodeSubject(s) {
  const b64 = btoa(String.fromCharCode(...new TextEncoder().encode(s)));
  return `=?utf-8?B?${b64}?=`;
}

function headline(type, subtype) {
  switch (type) {
    case "TEST": return "✅ MarkPix bildirim hattı çalışıyor";
    case "SUBSCRIBED":
      return subtype === "RESUBSCRIBE" ? "🎉 Abone geri döndü!" : "🎉 YENİ ABONELİK!";
    case "ONE_TIME_CHARGE": return "💰 TEK SEFERLİK SATIN ALMA (Lifetime?)";
    case "DID_RENEW": return "🔄 Abonelik yenilendi";
    case "DID_CHANGE_RENEWAL_STATUS":
      return subtype === "AUTO_RENEW_ENABLED" ? "👍 Oto-yenileme AÇILDI" : "⚠️ Oto-yenileme KAPATILDI (iptal niyeti)";
    case "DID_CHANGE_RENEWAL_PREF": return "🔀 Plan değişikliği";
    case "EXPIRED": return "⛔ Abonelik sona erdi";
    case "DID_FAIL_TO_RENEW": return "⚠️ Yenileme başarısız (ödeme sorunu)";
    case "GRACE_PERIOD_EXPIRED": return "⛔ Ödeme telafi süresi doldu";
    case "REFUND": return "↩️ İADE yapıldı";
    case "REFUND_DECLINED": return "✋ İade talebi reddedildi";
    case "REVOKE": return "⛔ Erişim geri alındı";
    case "PRICE_INCREASE": return "💲 Fiyat artışı bildirimi";
    default: return `ℹ️ ${type}${subtype ? " / " + subtype : ""}`;
  }
}

async function sendMail(env, subjectRaw, bodyText) {
  const bodyB64 = btoa(String.fromCharCode(...new TextEncoder().encode(bodyText)));
  const raw = [
    `From: MarkPix Satis <${FROM}>`,
    `To: <${TO}>`,
    `Subject: ${encodeSubject(subjectRaw)}`,
    `Message-ID: <${crypto.randomUUID()}@getmarkpix.com>`,
    `Date: ${new Date().toUTCString()}`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: base64",
    "",
    bodyB64,
  ].join("\r\n");
  await env.EMAIL.send(new EmailMessage(FROM, TO, raw));
}

function fmtDate(ms) {
  if (!ms) return "-";
  return new Date(ms).toLocaleString("tr-TR", { timeZone: "Europe/Istanbul" });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (env.PLAY_HOOK_TOKEN && url.pathname === `/play/${env.PLAY_HOOK_TOKEN}`) {
      return handlePlay(request, env, (subj, text) => sendMail(env, subj, text));
    }
    if (!env.HOOK_TOKEN || url.pathname !== `/asn/${env.HOOK_TOKEN}`) {
      return new Response("not found", { status: 404 });
    }
    if (request.method !== "POST") {
      return new Response("markpix-sale-alert up", { status: 200 });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return new Response("bad json", { status: 200 });
    }
    let payload, txn = null, renewal = null;
    try {
      payload = await verifyAppleJWS(body.signedPayload);
      const d = payload.data || {};
      if (d.signedTransactionInfo) txn = await verifyAppleJWS(d.signedTransactionInfo);
      if (d.signedRenewalInfo) renewal = await verifyAppleJWS(d.signedRenewalInfo);
    } catch (e) {
      return ignore(`jws: ${e?.message || e}`);
    }

    const now = Date.now();
    if (typeof payload.signedDate !== "number") return ignore("signedDate yok");
    if (now - payload.signedDate > MAX_AGE_MS) return ignore(`eski bildirim (${Math.round((now - payload.signedDate) / 3600_000)} sa)`);
    if (payload.signedDate - now > FUTURE_SKEW_MS) return ignore("signedDate gelecekte");

    const type = payload.notificationType || "?";
    const subtype = payload.subtype || "";
    const data = payload.data || {};
    const bundleId = data.bundleId || payload.summary?.bundleId;
    if (bundleId !== BUNDLE_ID) return ignore(`bundleId ${bundleId}`);
    if (txn && txn.bundleId && txn.bundleId !== BUNDLE_ID) return ignore("txn bundleId");

    const uuid = payload.notificationUUID;
    if (uuid && seenBefore(uuid)) {
      console.log("duplicate notification skipped:", uuid);
      return new Response("duplicate", { status: 200 });
    }
    if (uuid) seen.set(uuid, now);

    const sandbox = (data.environment || txn?.environment) === "Sandbox";

    const price = txn?.price != null && txn?.currency
      ? `${(txn.price / 1000).toFixed(2)} ${txn.currency}`
      : "-";

    const lines = [
      headline(type, subtype),
      "",
      `Olay        : ${type}${subtype ? " / " + subtype : ""}`,
      `Ürün        : ${txn?.productId || "-"}`,
      `Fiyat       : ${price}`,
      `Ülke        : ${txn?.storefront || "-"}`,
      `Ortam       : ${sandbox ? "SANDBOX (test)" : "Production"}`,
      `Satın alma  : ${fmtDate(txn?.purchaseDate)}`,
      `Bitiş       : ${fmtDate(txn?.expiresDate)}`,
      renewal?.autoRenewStatus != null
        ? `Oto-yenileme: ${renewal.autoRenewStatus === 1 ? "açık" : "KAPALI"}`
        : null,
      "",
      "— markpix-sale-alert",
    ].filter((l) => l !== null);

    const subjectRaw = `${sandbox ? "[TEST] " : ""}${headline(type, subtype)}${txn?.storefront ? " · " + txn.storefront : ""}`;
    try {
      await sendMail(env, subjectRaw, lines.join("\n"));
    } catch (e) {
      console.log("email send failed:", e.message);
      if (uuid) seen.delete(uuid);
      return new Response("email failed", { status: 500 }); // Apple tekrar dener
    }
    return new Response("ok", { status: 200 });
  },
};
