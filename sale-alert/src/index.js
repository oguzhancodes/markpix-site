// MarkPix Satış Bildirimi — App Store Server Notifications V2 (+ Google Play RTDN) → e-posta.
// Rotalar: POST /asn/<HOOK_TOKEN> (Apple) · POST /play/<PLAY_HOOK_TOKEN> (Play Pub/Sub push, bkz play.js)
// Apple her satın alma/yenileme/iptal olayında bu worker'a imzalı JSON POST'lar;
// worker payload'ı çözer ve Email Routing üzerinden Gmail'e özet mail atar.
// Güvenlik: URL'deki gizli token (HOOK_TOKEN secret) + bundleId kontrolü.
// Not: JWS imza zinciri doğrulanmıyor (sadece kendimize mail atıyoruz, risk düşük);
// token bilinmeden istek atılamaz, bilinse bile olabilecek en kötü şey sahte özet maili.

import { EmailMessage } from "cloudflare:email";
import { handlePlay } from "./play.js";

const BUNDLE_ID = "com.markpix.app";
const FROM = "satis@getmarkpix.com";
const TO = "oguzhan.tanriverdi9@gmail.com";

function decodeJWSPayload(jws) {
  try {
    const b64 = jws.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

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
    const payload = body.signedPayload ? decodeJWSPayload(body.signedPayload) : null;
    if (!payload) return new Response("no payload", { status: 200 });

    const type = payload.notificationType || "?";
    const subtype = payload.subtype || "";
    const data = payload.data || {};
    if (data.bundleId && data.bundleId !== BUNDLE_ID) {
      return new Response("ignored", { status: 200 });
    }

    const txn = data.signedTransactionInfo ? decodeJWSPayload(data.signedTransactionInfo) : null;
    const renewal = data.signedRenewalInfo ? decodeJWSPayload(data.signedRenewalInfo) : null;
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
      return new Response("email failed", { status: 500 }); // Apple tekrar dener
    }
    return new Response("ok", { status: 200 });
  },
};
