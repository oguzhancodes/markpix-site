// Apple App Store JWS (signedPayload / signedTransactionInfo / signedRenewalInfo) doğrulama.
// Saf WebCrypto + minimal DER ayrıştırıcı; harici bağımlılık yok.
//
// Zincir: x5c = [leaf, intermediate, root]
//   1) root, Apple Root CA - G3 ile BAYT BAYT aynı olmalı (SHA-256 parmak izi sabitlendi)
//   2) intermediate imzası root açık anahtarıyla, leaf imzası intermediate açık anahtarıyla doğrulanır
//   3) issuer/subject DN zinciri tutarlı, intermediate CA=true
//   4) Apple'ın OID'leri: leaf 1.2.840.113635.100.6.11.1, intermediate 1.2.840.113635.100.6.2.1
//   5) sertifikalar JWS'in signedDate anındaki geçerlilik aralığında (Apple kütüphanesi de
//      çevrimdışı modda signedDate kullanır)
//   6) JWS imzası (ES256) leaf açık anahtarıyla doğrulanır
// Not: OCSP/iptal kontrolü yapılmaz (Apple'ın kendi kütüphanesinde de opsiyonel).
//
// Parmak izi kaynağı: https://www.apple.com/certificateauthority/AppleRootCA-G3.cer
// (5 Ara 2026'da indirilip `openssl x509 -fingerprint -sha256` ile hesaplandı; geçerlilik 2039'a kadar)
const APPLE_ROOT_G3_SHA256 = "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179";

const OID_LEAF = "1.2.840.113635.100.6.11.1";
const OID_INTERMEDIATE = "1.2.840.113635.100.6.2.1";
const OID_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const CURVES = { "1.2.840.10045.3.1.7": ["P-256", 32], "1.3.132.0.34": ["P-384", 48] };
const SIG_HASH = { "1.2.840.10045.4.3.2": "SHA-256", "1.2.840.10045.4.3.3": "SHA-384" };

export class JwsError extends Error {}
const fail = (m) => { throw new JwsError(m); };

// ---------- base64 ----------

function b64ToBytes(s) {
  const t = s.replace(/-/g, "+").replace(/_/g, "/").replace(/\s/g, "");
  const bin = atob(t + "===".slice((t.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const bytesEq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---------- minimal DER ----------

// { tag, start (TLV başı), vStart (değer başı), end } — bytes üzerinde ofsetler
function tlv(bytes, pos) {
  if (pos + 2 > bytes.length) fail("DER: kısa");
  const tag = bytes[pos];
  if ((tag & 0x1f) === 0x1f) fail("DER: çok baytlı tag desteklenmiyor");
  let len = bytes[pos + 1];
  let p = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) fail("DER: uzunluk");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[p++];
  }
  const end = p + len;
  if (end > bytes.length) fail("DER: taşma");
  return { tag, start: pos, vStart: p, end };
}
function children(bytes, node) {
  const out = [];
  let p = node.vStart;
  while (p < node.end) {
    const c = tlv(bytes, p);
    out.push(c);
    p = c.end;
  }
  return out;
}
const raw = (bytes, n) => bytes.subarray(n.start, n.end);
const val = (bytes, n) => bytes.subarray(n.vStart, n.end);

function oidStr(v) {
  const parts = [Math.floor(v[0] / 40), v[0] % 40];
  let x = 0;
  for (let i = 1; i < v.length; i++) {
    x = x * 128 + (v[i] & 0x7f);
    if (!(v[i] & 0x80)) { parts.push(x); x = 0; }
  }
  return parts.join(".");
}

function derTime(bytes, n) {
  const s = new TextDecoder().decode(val(bytes, n));
  let y, rest;
  if (n.tag === 0x17) { // UTCTime YYMMDDHHMMSSZ
    const yy = +s.slice(0, 2);
    y = yy >= 50 ? 1900 + yy : 2000 + yy;
    rest = s.slice(2);
  } else if (n.tag === 0x18) { // GeneralizedTime YYYYMMDDHHMMSSZ
    y = +s.slice(0, 4);
    rest = s.slice(4);
  } else fail("DER: zaman tipi");
  return Date.UTC(y, +rest.slice(0, 2) - 1, +rest.slice(2, 4), +rest.slice(4, 6), +rest.slice(6, 8), +rest.slice(8, 10));
}

// ECDSA DER imza (SEQUENCE{INTEGER r, INTEGER s}) → WebCrypto ham r||s
function ecdsaDerToRaw(der, size) {
  const seq = tlv(der, 0);
  if (seq.tag !== 0x30) fail("imza biçimi");
  const [r, s] = children(der, seq);
  const out = new Uint8Array(size * 2);
  for (const [i, n] of [[0, r], [1, s]]) {
    let v = val(der, n);
    while (v.length > size && v[0] === 0) v = v.subarray(1);
    if (v.length > size) fail("imza uzunluğu");
    out.set(v, i * size + (size - v.length));
  }
  return out;
}

function parseCert(der) {
  const cert = tlv(der, 0);
  if (cert.tag !== 0x30 || cert.end !== der.length) fail("sertifika biçimi");
  const [tbs, sigAlg, sigVal] = children(der, cert);
  const t = children(der, tbs);
  let i = 0;
  if (t[0].tag === 0xa0) i++; // version [0]
  i++; // serialNumber
  i++; // signature AlgorithmIdentifier (dış sigAlg ile aynı)
  const issuer = t[i++];
  const validity = children(der, t[i++]);
  const subject = t[i++];
  const spki = t[i++];
  const ext = t.slice(i).find((n) => n.tag === 0xa3);

  const [spkiAlg] = children(der, spki);
  const spkiAlgParts = children(der, spkiAlg);
  if (oidStr(val(der, spkiAlgParts[0])) !== OID_EC_PUBLIC_KEY) fail("EC olmayan anahtar");
  const curve = CURVES[oidStr(val(der, spkiAlgParts[1]))];
  if (!curve) fail("desteklenmeyen eğri");

  const extensions = new Map(); // oid → değer baytları (OCTET STRING içi)
  if (ext) {
    const seq = children(der, ext)[0];
    for (const e of children(der, seq)) {
      const parts = children(der, e);
      extensions.set(oidStr(val(der, parts[0])), val(der, parts[parts.length - 1]));
    }
  }
  const sigBits = val(der, sigVal);
  if (sigBits[0] !== 0) fail("imza bit string");
  return {
    tbs: raw(der, tbs),
    sigHash: SIG_HASH[oidStr(val(der, children(der, sigAlg)[0]))] || fail("desteklenmeyen imza algoritması"),
    signature: sigBits.subarray(1),
    issuer: raw(der, issuer),
    subject: raw(der, subject),
    notBefore: derTime(der, validity[0]),
    notAfter: derTime(der, validity[1]),
    spki: raw(der, spki),
    curve,
    extensions,
  };
}

function isCA(cert) {
  const bc = cert.extensions.get(OID_BASIC_CONSTRAINTS);
  if (!bc) return false;
  const seq = tlv(bc, 0);
  const c = children(bc, seq);
  return c.length > 0 && c[0].tag === 0x01 && bc[c[0].vStart] !== 0;
}

const importKey = (cert) =>
  crypto.subtle.importKey("spki", cert.spki, { name: "ECDSA", namedCurve: cert.curve[0] }, false, ["verify"]);

// child'ın imzasını parent'ın açık anahtarıyla doğrula
async function verifyIssued(child, parent) {
  if (!bytesEq(child.issuer, parent.subject)) fail("issuer/subject zinciri kopuk");
  const key = await importKey(parent);
  const sig = ecdsaDerToRaw(child.signature, parent.curve[1]);
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: child.sigHash }, key, sig, child.tbs);
  if (!ok) fail("sertifika imzası geçersiz");
}

// ---------- JWS ----------

// İmzalı JWS'i doğrular, payload nesnesini döner; aksi halde JwsError fırlatır.
export async function verifyAppleJWS(jws) {
  if (typeof jws !== "string") fail("JWS yok");
  const parts = jws.split(".");
  if (parts.length !== 3) fail("JWS biçimi");
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(b64ToBytes(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(b64ToBytes(parts[1])));
  } catch {
    fail("JWS çözülemedi");
  }
  if (header.alg !== "ES256") fail(`alg ${header.alg}`);
  if (!Array.isArray(header.x5c) || header.x5c.length !== 3) fail("x5c 3 sertifika değil");

  const ders = header.x5c.map((c) => b64ToBytes(String(c)));
  const rootFp = hex(await crypto.subtle.digest("SHA-256", ders[2]));
  if (rootFp !== APPLE_ROOT_G3_SHA256) fail("kök sertifika Apple Root CA - G3 değil");

  const [leaf, inter, root] = ders.map(parseCert);
  if (!leaf.extensions.has(OID_LEAF)) fail("leaf Apple OID'i yok");
  if (!inter.extensions.has(OID_INTERMEDIATE)) fail("intermediate Apple OID'i yok");
  if (!isCA(inter)) fail("intermediate CA değil");

  const at = typeof payload.signedDate === "number" ? payload.signedDate : Date.now();
  for (const [name, c] of [["leaf", leaf], ["intermediate", inter], ["root", root]]) {
    if (at < c.notBefore || at > c.notAfter) fail(`${name} sertifikası süre dışı`);
  }

  await verifyIssued(inter, root);
  await verifyIssued(leaf, inter);

  if (leaf.curve[0] !== "P-256") fail("leaf P-256 değil (ES256)");
  const key = await importKey(leaf);
  const sig = b64ToBytes(parts[2]);
  if (sig.length !== 64) fail("JWS imza uzunluğu");
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    sig,
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
  );
  if (!ok) fail("JWS imzası geçersiz");
  return payload;
}
