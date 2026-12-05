// Google Play Real-time Developer Notifications (RTDN) → e-posta.
// Akış: Play → Pub/Sub topic (play-rtdn) → PUSH abonelik → POST /play/<PLAY_HOOK_TOKEN>
// RTDN gövdesi sadece purchaseToken/productId/notificationType taşır; ürün, ülke, fiyat
// için Play Developer API'ye servis hesabıyla (PLAY_SA_JSON secret) sorgu atılır.
//
// Güvenlik katmanları:
//  1) URL'deki gizli token (PLAY_HOOK_TOKEN secret) — index.js yönlendirmede kontrol eder
//  2) Pub/Sub gövdesindeki "subscription" adı PUBSUB_SUBSCRIPTION ile birebir eşleşmeli
//  3) Google OIDC: Authorization: Bearer <Google ID token> → imza (Google JWKS) + iss
//     accounts.google.com + aud (PUSH_OIDC_AUDIENCE) + email (PUSH_OIDC_EMAIL, email_verified)
//     PUSH_OIDC_REQUIRED="true" → token ZORUNLU. "false" (geçiş modu) → başlık yoksa geçer ama
//     başlık VARSA geçerli olmak zorunda (sahte/bozuk token = 403).
//  4) packageName com.markpix.app olmalı
// Hata stratejisi: Pub/Sub 2xx dışı her yanıtta tekrar dener. Kalıcı hatalarda (bozuk
// gövde, yanlış paket, beklenmeyen istisna) 200 döneriz; sadece e-posta gönderilemezse 500.
// Çift mail önlemi: (a) Play API çağrılarına 6 sn zaman aşımı → toplam süre ack süresinin
// (30 sn) altında kalır, Pub/Sub "yanıt gelmedi" diye tekrar göndermez; (b) aynı isolate'e
// gelen tekrar teslimler messageId ile elenir (en iyi çaba — KV yok, farklı isolate'e düşen
// nadir tekrar yine mail üretebilir).

const PKG = "com.markpix.app";
const FETCH_TIMEOUT_MS = 6000;
const timeout = () => AbortSignal.timeout(FETCH_TIMEOUT_MS);

// messageId → zaman (ms). "inflight" işaretli olanlar işlenirken gelen kopyaları da eler.
const seen = new Map();
const SEEN_TTL_MS = 6 * 3600_000;
function seenBefore(id) {
  if (!id) return false;
  const now = Date.now();
  if (seen.size > 500) for (const [k, t] of seen) if (now - t > SEEN_TTL_MS) seen.delete(k);
  const t = seen.get(id);
  return t !== undefined && now - t <= SEEN_TTL_MS;
}
const API = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${PKG}`;

const PLAN_TR = {
  markpix_pro_monthly: "Pro Aylık",
  markpix_pro_yearly: "Pro Yıllık",
  markpix_pro_lifetime: "Pro Ömür Boyu",
};

const SUB_EVENTS = {
  1: ["SUBSCRIPTION_RECOVERED", "✅ Abonelik kurtarıldı (ödeme düzeldi)"],
  2: ["SUBSCRIPTION_RENEWED", "🔄 Abonelik yenilendi"],
  3: ["SUBSCRIPTION_CANCELED", "⚠️ Abonelik iptal edildi (oto-yenileme kapandı)"],
  4: ["SUBSCRIPTION_PURCHASED", "🎉 YENİ ABONELİK!"],
  5: ["SUBSCRIPTION_ON_HOLD", "⏸️ Abonelik askıda (ödeme alınamadı, erişim durdu)"],
  6: ["SUBSCRIPTION_IN_GRACE_PERIOD", "⚠️ Ödeme sorunu — telafi süresinde"],
  7: ["SUBSCRIPTION_RESTARTED", "👍 Abone iptalden vazgeçti"],
  8: ["SUBSCRIPTION_PRICE_CHANGE_CONFIRMED", "💲 Fiyat değişikliği onaylandı"],
  9: ["SUBSCRIPTION_DEFERRED", "📅 Yenileme tarihi ertelendi"],
  10: ["SUBSCRIPTION_PAUSED", "⏸️ Abonelik duraklatıldı"],
  11: ["SUBSCRIPTION_PAUSE_SCHEDULE_CHANGED", "📅 Duraklatma planı değişti"],
  12: ["SUBSCRIPTION_REVOKED", "⛔ Abonelik erişimi geri alındı"],
  13: ["SUBSCRIPTION_EXPIRED", "⛔ Abonelik süresi doldu"],
  17: ["SUBSCRIPTION_ITEMS_CHANGED", "🔀 Plan değişikliği"],
  18: ["SUBSCRIPTION_CANCELLATION_SCHEDULED", "⚠️ İptal planlandı (taahhüt sonunda)"],
  19: ["SUBSCRIPTION_PRICE_CHANGE_UPDATED", "💲 Fiyat değişikliği güncellendi"],
  20: ["SUBSCRIPTION_PENDING_PURCHASE_CANCELED", "✋ Bekleyen ödeme iptal edildi"],
  21: ["SUBSCRIPTION_PLAN_TRANSITION_UPDATED", "🔀 Plan geçişi güncellendi"],
  22: ["SUBSCRIPTION_PRICE_STEP_UP_CONSENT_UPDATED", "💲 Fiyat artışı onayı güncellendi"],
};

// Sipariş tutarını çekmeye değer olaylar (para hareketi olanlar)
const SUB_MONEY_EVENTS = new Set([1, 2, 4, 7]);

const SUB_STATE_TR = {
  SUBSCRIPTION_STATE_PENDING: "ödeme bekleniyor",
  SUBSCRIPTION_STATE_ACTIVE: "aktif",
  SUBSCRIPTION_STATE_PAUSED: "duraklatıldı",
  SUBSCRIPTION_STATE_IN_GRACE_PERIOD: "telafi süresinde (ödeme sorunu)",
  SUBSCRIPTION_STATE_ON_HOLD: "askıda (erişim yok)",
  SUBSCRIPTION_STATE_CANCELED: "iptal (dönem sonuna kadar erişim var)",
  SUBSCRIPTION_STATE_EXPIRED: "süresi doldu",
  SUBSCRIPTION_STATE_PENDING_PURCHASE_CANCELED: "bekleyen ödeme iptal",
};

const ORDER_STATE_TR = {
  PENDING: "beklemede",
  PROCESSED: "tamamlandı",
  CANCELED: "iptal",
  PENDING_REFUND: "iade bekliyor",
  PARTIALLY_REFUNDED: "kısmi iade",
  REFUNDED: "iade edildi",
};

// ---------- yardımcılar ----------

function b64urlFromBytes(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const b64urlFromString = (str) => b64urlFromBytes(new TextEncoder().encode(str));
function bytesFromB64(b64) {
  const bin = atob(b64.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, ""));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
const jsonFromB64 = (b64) => JSON.parse(new TextDecoder().decode(bytesFromB64(b64)));

function fmtMoney(m) {
  if (!m || !m.currencyCode) return null;
  const v = Number(m.units || 0) + Number(m.nanos || 0) / 1e9;
  return `${v.toFixed(2)} ${m.currencyCode}`;
}
function fmtTime(t) {
  if (!t) return "-";
  const d = typeof t === "number" || /^\d+$/.test(String(t)) ? new Date(Number(t)) : new Date(t);
  if (isNaN(d)) return String(t);
  return d.toLocaleString("tr-TR", { timeZone: "Europe/Istanbul" });
}
const planName = (pid) => (pid ? `${PLAN_TR[pid] || pid}${PLAN_TR[pid] ? ` (${pid})` : ""}` : "-");

// ---------- Google servis hesabı → access token (RS256 JWT, WebCrypto) ----------

let cachedToken = null; // { token, exp } — isolate ömrü boyunca

async function accessToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (cachedToken && cachedToken.exp - 120 > now) return cachedToken.token;
  if (!env.PLAY_SA_JSON) throw new Error("PLAY_SA_JSON secret yok");
  const sa = JSON.parse(env.PLAY_SA_JSON);
  const pem = sa.private_key.replace(/-----[^-]+-----/g, "").replace(/\s/g, "");
  const key = await crypto.subtle.importKey(
    "pkcs8",
    bytesFromB64(pem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const header = b64urlFromString(JSON.stringify({ alg: "RS256", typ: "JWT", kid: sa.private_key_id }));
  const claims = b64urlFromString(
    JSON.stringify({
      iss: sa.client_email,
      scope: "https://www.googleapis.com/auth/androidpublisher",
      aud: sa.token_uri || "https://oauth2.googleapis.com/token",
      iat: now,
      exp: now + 3600,
    }),
  );
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(`${header}.${claims}`));
  const assertion = `${header}.${claims}.${b64urlFromBytes(new Uint8Array(sig))}`;
  const r = await fetch(sa.token_uri || "https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }),
    signal: timeout(),
  });
  const j = await r.json();
  if (!j.access_token) throw new Error(`token alınamadı: ${r.status} ${j.error || ""}`);
  cachedToken = { token: j.access_token, exp: now + (j.expires_in || 3600) };
  return cachedToken.token;
}

async function playGet(env, path) {
  const tok = await accessToken(env);
  const r = await fetch(`${API}${path}`, { headers: { authorization: `Bearer ${tok}` }, signal: timeout() });
  if (!r.ok) {
    let msg = "";
    try { msg = (await r.json())?.error?.message || ""; } catch {}
    throw new Error(`Play API ${r.status}${msg ? ": " + msg.slice(0, 120) : ""}`);
  }
  return r.json();
}

// Hata olursa null + not döner; mail yine de gider.
async function tryGet(env, path, notes) {
  try {
    return await playGet(env, path);
  } catch (e) {
    notes.push(`${path.split("/").slice(0, 3).join("/")}: ${e.message}`);
    return null;
  }
}

// ---------- Pub/Sub OIDC doğrulama ----------

let cachedCerts = null; // { keys, exp }

async function googleKey(kid, forceRefresh) {
  const now = Date.now();
  if (forceRefresh || !cachedCerts || cachedCerts.exp < now) {
    const r = await fetch("https://www.googleapis.com/oauth2/v3/certs", { signal: timeout() });
    if (!r.ok) throw new Error(`certs ${r.status}`);
    cachedCerts = { keys: (await r.json()).keys || [], exp: now + 3600_000 };
  }
  return cachedCerts.keys.find((k) => k.kid === kid) || null;
}

// null = geçerli; aksi halde sebep metni
async function verifyOidc(token, env, expectedAud) {
  if (!env.PUSH_OIDC_EMAIL) return "PUSH_OIDC_EMAIL tanımlı değil";
  const [h, p, s] = token.split(".");
  if (!h || !p || !s) return "JWT biçimi bozuk";
  let header, claims;
  try { header = jsonFromB64(h); claims = jsonFromB64(p); } catch { return "JWT çözülemedi"; }
  if (header.alg !== "RS256") return "alg";
  let jwk;
  try {
    jwk = (await googleKey(header.kid, false)) || (await googleKey(header.kid, true)); // anahtar rotasyonu
  } catch (e) {
    return `certs alınamadı: ${e.message}`;
  }
  if (!jwk) return "kid bulunamadı";
  let ok = false;
  try {
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, bytesFromB64(s), new TextEncoder().encode(`${h}.${p}`));
  } catch { ok = false; }
  if (!ok) return "imza geçersiz";
  const now = Date.now() / 1000;
  if (!["accounts.google.com", "https://accounts.google.com"].includes(claims.iss)) return "iss";
  if (typeof claims.exp !== "number" || claims.exp + 60 < now) return "süresi dolmuş";
  if (typeof claims.iat === "number" && claims.iat - 300 > now) return "iat gelecekte";
  if (claims.aud !== expectedAud) return "aud";
  if (claims.email !== env.PUSH_OIDC_EMAIL || claims.email_verified !== true) return "email";
  return null;
}

// ---------- olay → mail içeriği ----------

async function describe(env, n) {
  const notes = [];
  const out = { headline: "", event: "", product: null, price: null, country: null, test: false, extra: [] };

  if (n.testNotification) {
    out.headline = "✅ MarkPix Android bildirim hattı çalışıyor";
    out.event = "TEST_NOTIFICATION (Play Console)";
    return { ...out, notes };
  }

  if (n.subscriptionNotification) {
    const sn = n.subscriptionNotification;
    const [code, tr] = SUB_EVENTS[sn.notificationType] || [`SUBSCRIPTION_${sn.notificationType}`, `ℹ️ Abonelik olayı (${sn.notificationType})`];
    out.headline = tr;
    out.event = code;
    const sub = await tryGet(env, `/purchases/subscriptionsv2/tokens/${encodeURIComponent(sn.purchaseToken)}`, notes);
    if (sub) {
      const li = (sub.lineItems || [])[0] || {};
      out.product = li.productId || sn.subscriptionId || null;
      out.country = sub.regionCode || null;
      out.test = !!sub.testPurchase;
      out.extra.push(`Durum       : ${SUB_STATE_TR[sub.subscriptionState] || sub.subscriptionState || "-"}`);
      if (li.offerDetails?.basePlanId) out.extra.push(`Temel plan  : ${li.offerDetails.basePlanId}${li.offerDetails.offerId ? " · teklif " + li.offerDetails.offerId : ""}`);
      if (li.expiryTime) out.extra.push(`Bitiş       : ${fmtTime(li.expiryTime)}`);
      if (li.autoRenewingPlan) out.extra.push(`Oto-yenileme: ${li.autoRenewingPlan.autoRenewEnabled ? "açık" : "KAPALI"}`);
      const recurring = fmtMoney(li.autoRenewingPlan?.recurringPrice);
      const orderId = li.latestSuccessfulOrderId || sub.latestOrderId;
      if (orderId) out.extra.push(`Sipariş     : ${orderId}`);
      if (SUB_MONEY_EVENTS.has(sn.notificationType) && orderId) {
        const order = await tryGet(env, `/orders/${encodeURIComponent(orderId)}`, notes);
        out.price = fmtMoney(order?.total);
        if (order?.developerRevenueInBuyerCurrency) out.extra.push(`Net gelir   : ${fmtMoney(order.developerRevenueInBuyerCurrency)}`);
        out.country = out.country || order?.buyerAddress?.buyerCountry || null;
      }
      if (!out.price && recurring) out.price = `${recurring} (liste/yenileme fiyatı)`;
      const cancel = sub.canceledStateContext;
      if (cancel?.userInitiatedCancellation) {
        const reasons = { CANCEL_SURVEY_REASON_NOT_ENOUGH_USAGE: "yeterince kullanmıyor", CANCEL_SURVEY_REASON_TECHNICAL_ISSUES: "teknik sorun", CANCEL_SURVEY_REASON_COST_RELATED: "fiyat", CANCEL_SURVEY_REASON_FOUND_BETTER_APP: "daha iyi uygulama buldu", CANCEL_SURVEY_REASON_OTHERS: "diğer" };
        const sr = cancel.userInitiatedCancellation.cancelSurveyResult;
        out.extra.push(`İptal nedeni: kullanıcı${sr?.reason ? " · " + (reasons[sr.reason] || sr.reason) : ""}${sr?.reasonUserInput ? ' · "' + String(sr.reasonUserInput).slice(0, 200) + '"' : ""}`);
      } else if (cancel?.systemInitiatedCancellation) out.extra.push("İptal nedeni: sistem (ödeme alınamadı)");
      else if (cancel?.developerInitiatedCancellation) out.extra.push("İptal nedeni: geliştirici");
      else if (cancel?.replacementCancellation) out.extra.push("İptal nedeni: başka plana geçiş");
    }
    return { ...out, notes };
  }

  if (n.oneTimeProductNotification) {
    const on = n.oneTimeProductNotification;
    out.product = on.sku || null;
    const lifetime = on.sku === "markpix_pro_lifetime";
    if (on.notificationType === 1) {
      out.headline = lifetime ? "💰 ÖMÜR BOYU SATIN ALMA!" : "💰 Tek seferlik satın alma";
      out.event = "ONE_TIME_PRODUCT_PURCHASED";
    } else if (on.notificationType === 2) {
      out.headline = "✋ Tek seferlik satın alma iptal edildi";
      out.event = "ONE_TIME_PRODUCT_CANCELED";
    } else {
      out.headline = `ℹ️ Tek seferlik ürün olayı (${on.notificationType})`;
      out.event = `ONE_TIME_PRODUCT_${on.notificationType}`;
    }
    const p = await tryGet(env, `/purchases/productsv2/tokens/${encodeURIComponent(on.purchaseToken)}`, notes);
    if (p) {
      out.product = p.productLineItem?.[0]?.productId || out.product;
      out.country = p.regionCode || null;
      out.test = !!p.testPurchaseContext;
      if (p.purchaseStateContext?.purchaseState) out.extra.push(`Durum       : ${p.purchaseStateContext.purchaseState}`);
      if (p.purchaseCompletionTime) out.extra.push(`Satın alma  : ${fmtTime(p.purchaseCompletionTime)}`);
      if (p.orderId) {
        out.extra.push(`Sipariş     : ${p.orderId}`);
        const order = await tryGet(env, `/orders/${encodeURIComponent(p.orderId)}`, notes);
        out.price = fmtMoney(order?.total);
        if (order?.developerRevenueInBuyerCurrency) out.extra.push(`Net gelir   : ${fmtMoney(order.developerRevenueInBuyerCurrency)}`);
      }
    }
    return { ...out, notes };
  }

  if (n.voidedPurchaseNotification) {
    const v = n.voidedPurchaseNotification;
    out.headline = v.refundType === 2 ? "↩️ KISMİ İADE / geri ödeme" : "↩️ İADE / geri ödeme yapıldı";
    out.event = `VOIDED_PURCHASE (${v.productType === 1 ? "abonelik" : v.productType === 2 ? "tek seferlik" : v.productType})`;
    if (v.orderId) {
      out.extra.push(`Sipariş     : ${v.orderId}`);
      const order = await tryGet(env, `/orders/${encodeURIComponent(v.orderId)}`, notes);
      if (order) {
        out.product = order.lineItems?.[0]?.productId || null;
        out.price = fmtMoney(order.total);
        out.country = order.buyerAddress?.buyerCountry || null;
        if (order.state) out.extra.push(`Sipariş durumu: ${ORDER_STATE_TR[order.state] || order.state}`);
        const ref = order.orderHistory?.refundEvent;
        if (ref?.refundDetails?.total) out.extra.push(`İade tutarı : ${fmtMoney(ref.refundDetails.total)}`);
        if (ref?.refundReason) out.extra.push(`İade nedeni : ${ref.refundReason === "CHARGEBACK" ? "ters ibraz (chargeback)" : ref.refundReason}`);
      }
    }
    return { ...out, notes };
  }

  if (n.pendingRefundReviewNotification) {
    const r = n.pendingRefundReviewNotification;
    out.headline = "⚠️ Ters ibraz incelemesi — 24 saat içinde yanıt gerekli";
    out.event = "PENDING_REFUND_REVIEW";
    out.extra.push(`Sipariş     : ${r.orderId || "-"}`);
    out.extra.push("Yapılacak   : Play Console → Sipariş yönetimi'nden siparişi incele (ReviewRefund API)");
    return { ...out, notes };
  }

  out.headline = "ℹ️ Bilinmeyen Play bildirimi";
  out.event = Object.keys(n).filter((k) => k.endsWith("Notification")).join(",") || "?";
  return { ...out, notes };
}

// ---------- giriş noktası ----------

export async function handlePlay(request, env, sendMail) {
  if (request.method !== "POST") return new Response("markpix-sale-alert play up", { status: 200 });

  let body;
  try { body = await request.json(); } catch { return new Response("bad json", { status: 200 }); }

  if (!env.PUBSUB_SUBSCRIPTION || body.subscription !== env.PUBSUB_SUBSCRIPTION) {
    console.log("rejected subscription:", body.subscription);
    return new Response("forbidden", { status: 403 });
  }
  const required = env.PUSH_OIDC_REQUIRED === "true";
  const auth = request.headers.get("authorization");
  if (auth || required) {
    const m = (auth || "").match(/^Bearer\s+(\S+)$/i);
    const err = m ? await verifyOidc(m[1], env, env.PUSH_OIDC_AUDIENCE || request.url) : "Authorization yok/bozuk";
    if (err) {
      console.log("oidc rejected:", err);
      return new Response("forbidden", { status: 403 });
    }
  } else {
    console.log("oidc: token yok (geçiş modu, PUSH_OIDC_REQUIRED != true)");
  }

  let n;
  try { n = jsonFromB64(body.message?.data || ""); } catch { return new Response("bad data", { status: 200 }); }
  if (!n || typeof n !== "object") return new Response("bad data", { status: 200 });
  if (n.packageName && n.packageName !== PKG) return new Response("ignored", { status: 200 });

  const msgId = body.message?.messageId || body.message?.message_id || null;
  if (seenBefore(msgId)) {
    console.log("duplicate delivery skipped:", msgId);
    return new Response("duplicate", { status: 200 });
  }
  if (msgId) seen.set(msgId, Date.now()); // inflight; mail başarısız olursa silinir

  let d;
  try {
    d = await describe(env, n);
  } catch (e) {
    // Beklenmeyen istisna 500'e dönüşüp 7 gün tekrar-deneme döngüsü yaratmasın: ham olayla mail at.
    d = { headline: "ℹ️ Play bildirimi (çözümlenemedi)", event: Object.keys(n).join(","), product: null,
          price: null, country: null, test: false, extra: [], notes: [`describe: ${e?.message || e}`] };
  }
  const lines = [
    d.headline,
    "",
    `Platform    : Google Play (Android)`,
    `Olay        : ${d.event}`,
    `Ürün        : ${planName(d.product)}`,
    `Fiyat       : ${d.price || "-"}`,
    `Ülke        : ${d.country || "-"}`,
    `Ortam       : ${d.test ? "TEST (lisans test hesabı)" : n.testNotification ? "Play Console test" : d.notes.length ? "bilinmiyor (Play API doğrulayamadı)" : "Production"}`,
    `Olay zamanı : ${fmtTime(n.eventTimeMillis)}`,
    ...d.extra,
    ...(d.notes.length ? ["", "Not (zenginleştirme hatası):", ...d.notes.map((x) => "  " + x)] : []),
    "",
    `Pub/Sub mesaj: ${body.message?.messageId || "-"}`,
    "— markpix-sale-alert (Play RTDN)",
  ];
  const subject = `${d.test ? "[TEST] " : ""}[Android] ${d.headline}${d.country ? " · " + d.country : ""}${d.notes.length ? " (doğrulanamadı)" : ""}`;

  try {
    await sendMail(subject, lines.join("\n"));
  } catch (e) {
    console.log("email send failed:", e.message);
    if (msgId) seen.delete(msgId);
    return new Response("email failed", { status: 500 }); // Pub/Sub tekrar dener
  }
  return new Response("ok", { status: 200 });
}
