/* Silicon Oath // Zero-Backend Browser Cryptographic Certificate Verifier (SO-CERT v3 / v2)
 * Verifies Ed25519 Root-Delegated chains AND Android Hardware Keystore P-256 TEE certificates
 * 100% client-side in the buyer's browser — zero server calls for certificate data (ODPC Act 2019).
 */
(() => {
  "use strict";

  const ROOT_PUB_HEX = "8bd6c264c2405ddc1e65e6bd498515ccc71dd91098d14e96b9a0a58b6d1315fe";
  const REVOCATIONS_URL = "./revocations.json";
  const ENC = new TextEncoder();
  const DEC = new TextDecoder("utf-8", { fatal: false });

  // ---------- Binary / Hex / Base64URL helpers ----------
  function hexToBytes(hex) {
    const h = String(hex || "").trim().toLowerCase();
    if (!h || h.length % 2 !== 0 || !/^[0-9a-f]+$/.test(h)) return null;
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function bytesToHex(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
  }

  function b64uToBytes(s) {
    let b = String(s || "").trim().replace(/-/g, "+").replace(/_/g, "/");
    while (b.length % 4) b += "=";
    const bin = atob(b);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function b64ToBytes(s) {
    const bin = atob(String(s || "").trim());
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function sha256Hex(bytes) {
    const dig = await crypto.subtle.digest("SHA-256", bytes);
    return bytesToHex(new Uint8Array(dig));
  }

  async function sha512(bytes) {
    return new Uint8Array(await crypto.subtle.digest("SHA-512", bytes));
  }

  function concatBytes(...arrs) {
    let total = 0;
    for (const a of arrs) total += a.length;
    const out = new Uint8Array(total);
    let off = 0;
    for (const a of arrs) {
      out.set(a, off);
      off += a.length;
    }
    return out;
  }

  const MAX_PROOF_BYTES = 32768;

  async function unpackProof(b64u) {
    if (String(b64u || "").length > MAX_PROOF_BYTES * 2) {
      throw new Error("Proof envelope exceeds 32KB safety limit.");
    }
    const raw = b64uToBytes(b64u);
    if (raw.length > MAX_PROOF_BYTES) {
      throw new Error("Proof blob exceeds 32KB safety limit.");
    }
    let jsonBytes = raw;
    let zlibSlice = null;
    if (raw.length >= 3 && raw[0] === 0x5a && raw[1] === 0x78) {
      // Canonical so_cert_crypto.py format: b"Z" + zlib.compress(raw, 9)
      zlibSlice = raw.slice(1);
    } else if (raw.length >= 2 && raw[0] === 0x78) {
      zlibSlice = raw;
    }
    if (zlibSlice !== null) {
      if (typeof DecompressionStream !== "function") {
        throw new Error("Browser lacks zlib DecompressionStream (please update Chrome/Safari).");
      }
      const ds = new DecompressionStream("deflate");
      const writer = ds.writable.getWriter();
      writer.write(zlibSlice).catch(() => {});
      writer.close().catch(() => {});
      const chunks = [];
      let totalBytes = 0;
      const reader = ds.readable.getReader();
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        totalBytes += value.length;
        if (totalBytes > MAX_PROOF_BYTES) {
          await reader.cancel().catch(() => {});
          throw new Error("Compressed proof exceeds 32KB safety limit (zip-bomb blocked).");
        }
        chunks.push(value);
      }
      jsonBytes = concatBytes(...chunks);
    }
    // IMPORTANT: expectedSeal hashes `raw` (the exact base64url-decoded blob), matching so_cert_crypto.py!
    return { proofBytes: raw, proof: JSON.parse(DEC.decode(jsonBytes)) };
  }

  // ---------- Pure-JS RFC 8032 Ed25519 Verifier (BigInt fallback for older Chrome/Safari) ----------
  const ED_P = (1n << 255n) - 19n;
  const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const ED_D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
  const ED_I = 19681161376707505956807079304988542015446066515923890162744021073123829784752n;
  const ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
  const ED_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
  const ED_BASE = [ED_BX, ED_BY, 1n, (ED_BX * ED_BY) % ED_P];
  const ED_ZERO = [0n, 1n, 1n, 0n];

  function mod(a, m = ED_P) {
    const r = a % m;
    return r >= 0n ? r : r + m;
  }

  function powMod(base, exp, m = ED_P) {
    let res = 1n, b = mod(base, m), e = exp;
    while (e > 0n) {
      if (e & 1n) res = (res * b) % m;
      b = (b * b) % m;
      e >>= 1n;
    }
    return res;
  }

  function invMod(a) {
    return powMod(a, ED_P - 2n, ED_P);
  }

  function edAdd(P, Q) {
    const A = mod((P[1] - P[0]) * (Q[1] - Q[0]));
    const B = mod((P[1] + P[0]) * (Q[1] + Q[0]));
    const C = mod(2n * P[3] * Q[3] * ED_D);
    const D = mod(2n * P[2] * Q[2]);
    const E = mod(B - A), F = mod(D - C), G = mod(D + C), H = mod(B + A);
    return [mod(E * F), mod(G * H), mod(F * G), mod(E * H)];
  }

  function edMul(P, k) {
    let R = ED_ZERO, A = P, n = k;
    while (n > 0n) {
      if (n & 1n) R = edAdd(R, A);
      A = edAdd(A, A);
      n >>= 1n;
    }
    return R;
  }

  function edEq(P, Q) {
    return mod(P[0] * Q[2]) === mod(Q[0] * P[2]) && mod(P[1] * Q[2]) === mod(Q[1] * P[2]);
  }

  function leBytesToBigInt(bytes) {
    let v = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
    return v;
  }

  function edDecodePoint(bytes) {
    if (!bytes || bytes.length !== 32) return null;
    const copy = new Uint8Array(bytes);
    const sign = (copy[31] >> 7) & 1;
    copy[31] &= 0x7f;
    const y = leBytesToBigInt(copy);
    if (y >= ED_P) return null;
    const y2 = mod(y * y);
    const u = mod(y2 - 1n);
    const v = mod(ED_D * y2 + 1n);
    let x = mod(u * invMod(v));
    x = powMod(x, (ED_P + 3n) >> 3n);
    if (mod(v * x * x - u) !== 0n) {
      if (mod(v * x * x + u) !== 0n) return null;
      x = mod(x * ED_I);
    }
    if (x === 0n && sign === 1) return null;
    if ((x & 1n) !== BigInt(sign)) x = mod(ED_P - x);
    return [x, y, 1n, mod(x * y)];
  }

  async function verifyEd25519Pure(msgBytes, sigBytes, pubBytes) {
    if (!sigBytes || sigBytes.length !== 64 || !pubBytes || pubBytes.length !== 32) return false;
    const A = edDecodePoint(pubBytes);
    const R = edDecodePoint(sigBytes.slice(0, 32));
    if (!A || !R) return false;
    const S = leBytesToBigInt(sigBytes.slice(32, 64));
    if (S >= ED_L) return false;
    const h = await sha512(concatBytes(sigBytes.slice(0, 32), pubBytes, msgBytes));
    const k = leBytesToBigInt(h) % ED_L;
    const left = edMul(ED_BASE, S);
    const right = edAdd(R, edMul(A, k));
    return edEq(left, right);
  }

  async function verifyEd25519Hex(message, sigHex, pubHex) {
    const sig = hexToBytes(sigHex);
    const pub = hexToBytes(pubHex);
    if (!sig || sig.length !== 64 || !pub || pub.length !== 32) return false;
    const msgBytes = ENC.encode(message);
    // Try native WebCrypto Ed25519 first (sub-millisecond on Chrome 113+ / Safari 17+)
    try {
      const key = await crypto.subtle.importKey("raw", pub, { name: "Ed25519" }, false, ["verify"]);
      return await crypto.subtle.verify("Ed25519", key, sig, msgBytes);
    } catch {
      return await verifyEd25519Pure(msgBytes, sig, pub);
    }
  }

  // ---------- ECDSA P-256 (Android Hardware Keystore TEE) ----------
  function derToP1363(der) {
    if (!der || der.length < 8 || der[0] !== 0x30) return null;
    let i = 2;
    if (der[1] & 0x80) i = 2 + (der[1] & 0x7f);
    if (der[i++] !== 0x02) return null;
    const rLen = der[i++];
    const rBytes = der.slice(i, i + rLen);
    i += rLen;
    if (der[i++] !== 0x02) return null;
    const sLen = der[i++];
    const sBytes = der.slice(i, i + sLen);
    const out = new Uint8Array(64);
    const copyPad = (src, dstOff) => {
      let s = src;
      while (s.length > 32 && s[0] === 0) s = s.slice(1);
      if (s.length > 32) return false;
      out.set(s, dstOff + (32 - s.length));
      return true;
    };
    if (!copyPad(rBytes, 0) || !copyPad(sBytes, 32)) return null;
    return out;
  }

  async function verifyP256Tee(pubHex, message, sigB64) {
    const pubBytes = hexToBytes(pubHex);
    if (!pubBytes || pubBytes.length !== 65 || pubBytes[0] !== 0x04) return false;
    const rawSig = derToP1363(b64ToBytes(sigB64));
    if (!rawSig) return false;
    const key = await crypto.subtle.importKey(
      "raw",
      pubBytes,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, rawSig, ENC.encode(message));
  }

  // ---------- Delegation & Live Revocations ----------
  function delegCertMsg(c) {
    if (!c || typeof c !== "object") return "";
    if (c.v === 2) {
      return `FLEET_DELEG_v2|${c.master}|${c.sub}|${c.max_devices}|${c.max_hours}|${c.max_credits}|${c.max_offline_ttl_s}|${c.expiry}`;
    }
    return `FLEET_DELEG_v1|${c.master}|${c.sub}|${c.max_devices}|${c.max_hours}|${c.expiry}`;
  }

  async function verifyDelegCert(cert, checkTs, revSet) {
    if (!cert || typeof cert !== "object") return "Malformed delegation certificate";
    const ok = await verifyEd25519Hex(delegCertMsg(cert), cert.sig, ROOT_PUB_HEX);
    if (!ok) return "Delegation certificate is NOT signed by Silicon Oath Root Authority";
    if (checkTs >= Number(cert.expiry || 0)) return "Delegation certificate expired at issuance time";
    if (revSet.has(String(cert.sub || ""))) return "Issuing delegated authority was REVOKED";
    return null;
  }

  async function fetchLiveRevocations() {
    const revSet = new Set();
    let meta = { live: false, epoch: null, ts: null, count: 0 };
    try {
      const resp = await fetch(`${REVOCATIONS_URL}?t=${Math.floor(Date.now() / 60000)}`, { cache: "no-store" });
      if (!resp.ok) return { revSet, meta };
      const data = await resp.json();
      for (const arr of [data?.base_root?.subs, data?.base_root?.revoked, data?.subs, data?.revoked]) {
        if (Array.isArray(arr)) {
          for (const x of arr) revSet.add(String(x));
        }
      }
      meta = {
        live: true,
        epoch: data?.authority_epoch ?? null,
        ts: data?.ts ?? null,
        count: revSet.size,
      };
    } catch {
      // Offline / file:// fallback: continue cryptographic signature verification cleanly
    }
    return { revSet, meta };
  }

  function freshnessInfo(issuedTs, nowTs) {
    if (!issuedTs) return { tag: "LEGACY_NO_TIMESTAMP", note: "No issuance timestamp recorded.", ageHours: null };
    if (issuedTs > nowTs + 600) {
      return { tag: "FUTURE_CLOCK_SKEW", note: "WARNING: Certificate timestamp is in the future — verify station/device clock before trusting!", ageHours: -1 };
    }
    const ageH = Math.max(0, (nowTs - issuedTs) / 3600);
    if (ageH <= 48) return { tag: "FRESH", note: `Freshly verified (${ageH.toFixed(1)}h ago — valid 7-day escrow window).`, ageHours: ageH };
    if (ageH <= 168) return { tag: "AGING", note: `Issued ${(ageH / 24).toFixed(1)} days ago — confirm hardware has not been opened since.`, ageHours: ageH };
    return { tag: "STALE_EXPIRED", note: `EXPIRED (${(ageH / 24).toFixed(1)} days old > 7-day escrow window) — request a fresh scan!`, ageHours: ageH };
  }

  function normalizePayloadInput(rawInput) {
    let txt = String(rawInput || "").trim();
    if (!txt) return "";
    // Support pasting an ENTIRE multi-line WhatsApp report bubble, verify URL, or raw token!
    const hashMatch = txt.match(/#(SO-CERT\|v[23]\|[^\s"'<>`]+)/);
    if (hashMatch) {
      txt = hashMatch[1];
    } else {
      const m = txt.match(/(SO-CERT\|v[23]\|[^\r\n`]+)/);
      if (m) txt = m[1].trim();
    }
    txt = txt.replace(/^[`"']+|[`"']+$/g, "");
    try {
      if (/%[0-9a-fA-F]{2}/.test(txt)) txt = decodeURIComponent(txt);
    } catch {
      // Keep raw if malformed percent escape
    }
    return txt.trim();
  }

  async function verifyCertificate(rawInput) {
    const token = normalizePayloadInput(rawInput);
    const { revSet, meta: revMeta } = await fetchLiveRevocations();
    const parts = token.split("|");
    if (parts.length < 13 || parts[0] !== "SO-CERT" || (parts[1] !== "v2" && parts[1] !== "v3")) {
      return { authentic: false, status: "INVALID", error: "Malformed certificate payload (expected SO-CERT|v3|... or SO-CERT|v2|...).", revMeta };
    }

    const ver = parts[1];
    const sealClaim = parts[12].toUpperCase();
    if (!sealClaim.startsWith("SO-IOS-") && !sealClaim.startsWith("SO-AND-")) {
      return { authentic: false, status: "INVALID", error: "Invalid Silicon Oath seal prefix.", revMeta };
    }
    const prefix = sealClaim.startsWith("SO-AND-") ? "SO-AND-" : "SO-IOS-";
    const platform = prefix === "SO-AND-" ? "ANDROID" : "APPLE_IOS";

    if (parts[10].toUpperCase().startsWith("DEMO_")) {
      return {
        authentic: false,
        status: "DEMO_SAMPLE",
        error: "DEMO SAMPLE CERTIFICATE ONLY — Issued for showroom demonstration, NOT valid for real purchase or escrow!",
        seal: sealClaim,
        station: parts[10],
        revMeta,
      };
    }

    const nowTs = Math.floor(Date.now() / 1000);
    const issuedTs = /^\d+$/.test(parts[11]) ? Number(parts[11]) : 0;
    const fresh = freshnessInfo(issuedTs, nowTs);

    if (ver === "v3") {
      if (parts.length !== 14 || !parts[13]) {
        return { authentic: false, status: "INVALID", error: "SO-CERT|v3 missing cryptographic proof envelope.", revMeta };
      }
      let unpacked;
      try {
        unpacked = await unpackProof(parts[13]);
      } catch (err) {
        return { authentic: false, status: "FORGERY_DETECTED", error: `Corrupted v3 proof envelope: ${err.message}`, revMeta };
      }
      const { proofBytes, proof } = unpacked;
      const expectedSeal = prefix + (await sha256Hex(proofBytes)).slice(0, 16).toUpperCase();
      if (sealClaim !== expectedSeal) {
        return { authentic: false, status: "FORGERY_DETECTED", error: "TAMPERED SEAL: Certificate seal does NOT match cryptographic proof!", revMeta };
      }
      if (revSet.has(parts[10])) {
        return { authentic: false, status: "REVOKED_STATION", error: `ISSUING STATION REVOKED (${parts[10]}) — Do NOT trust certificates from this station!`, revMeta };
      }

      const canonV3 = parts.slice(0, 12).join("|");
      const signMsg = "SO_CERT_v3|" + canonV3;
      const ptype = String(proof.t || "");
      let cryptoTier = "";

      if (ptype === "ed25519_dlg") {
        const why = await verifyDelegCert(proof.c, issuedTs || nowTs, revSet);
        if (why) {
          return {
            authentic: false,
            status: why.toUpperCase().includes("REVOKED") ? "REVOKED_STATION" : "FORGERY_DETECTED",
            error: `CRYPTO CHAIN FAILED: ${why}`,
            revMeta,
          };
        }
        const sigOk = await verifyEd25519Hex(signMsg, proof.s, proof.c.sub);
        if (!sigOk) {
          return { authentic: false, status: "FORGERY_DETECTED", error: "TAMPERED CERTIFICATE: Ed25519 signature invalid! One or more fields were altered.", revMeta };
        }
        cryptoTier = "ROOT_ED25519_CHAIN_v3";
      } else if (ptype === "p256_tee") {
        const n = String(proof.n || ""), h = String(proof.h || ""), pub = String(proof.p || "");
        const bindSig = String(proof.b || ""), sigB64 = String(proof.s || "");
        if (n !== parts[10]) {
          return { authentic: false, status: "FORGERY_DETECTED", error: "STATION SPOOFING DETECTED: Signed station node does not match certificate!", revMeta };
        }
        const kid = pub ? await sha256Hex(hexToBytes(pub)) : "";
        if (revSet.has(n) || (kid && revSet.has(kid))) {
          return { authentic: false, status: "REVOKED_STATION", error: "HARDWARE KEY REVOKED by Silicon Oath Fleet Authority — Do NOT trust!", revMeta };
        }
        const bMsg = "SO_DEVICE_ENROLLMENT_v1|" + JSON.stringify([n, h, pub]);
        let boundOk = Boolean(pub) && await verifyEd25519Hex(bMsg, bindSig, ROOT_PUB_HEX);
        if (!boundOk && proof.d && typeof proof.d === "object") {
          const whyD = await verifyDelegCert(proof.d, issuedTs || nowTs, revSet);
          if (!whyD) boundOk = await verifyEd25519Hex(bMsg, bindSig, proof.d.sub);
        }
        if (!boundOk) {
          return { authentic: false, status: "FORGERY_DETECTED", error: "UNAUTHORIZED SIGNER: Hardware P-256 key is NOT certified by Silicon Oath Root Authority!", revMeta };
        }
        const teeOk = await verifyP256Tee(pub, signMsg, sigB64);
        if (!teeOk) {
          return { authentic: false, status: "FORGERY_DETECTED", error: "TAMPERED CERTIFICATE: Hardware TEE ECDSA P-256 signature invalid!", revMeta };
        }
        cryptoTier = "HARDWARE_TEE_P256_v3";
      } else {
        return { authentic: false, status: "FORGERY_DETECTED", error: `Unknown v3 proof type: ${ptype}`, revMeta };
      }

      return {
        authentic: true,
        status: fresh.tag === "STALE_EXPIRED" ? "AUTHENTIC_BUT_EXPIRED" : (fresh.tag === "FUTURE_CLOCK_SKEW" ? "AUTHENTIC_FUTURE_CLOCK" : "AUTHENTIC"),
        cryptoTier,
        platform,
        seal: sealClaim,
        model: parts[2],
        os: parts[3],
        score: parts[4],
        verdict: parts[5],
        battery: parts[6],
        cycles: parts[7],
        origin: parts[8],
        region: parts[9],
        station: parts[10],
        issuedTs,
        issuedUtc: issuedTs ? new Date(issuedTs * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "Unknown",
        freshness: fresh.tag,
        freshNote: fresh.note,
        revMeta,
        token,
      };
    }

    // Legacy v2 notice (asymmetric v3 is the standard; v2 cannot be independently root-verified publicly)
    return {
      authentic: false,
      status: "LEGACY_V2",
      error: "Legacy v2 hash certificate — upgrade station or ask for a bank-grade SO-CERT|v3 asymmetrically signed scan.",
      seal: sealClaim,
      revMeta,
    };
  }

  globalThis.__SO_VERIFY__ = verifyCertificate;

  // ---------- UI Binding ----------
  const $ = id => document.getElementById(id);

  function renderResult(res) {
    const box = $("result-card");
    const badge = $("result-badge");
    const title = $("result-title");
    const sub = $("result-sub");
    const dl = $("result-fields");
    const tamperBtn = $("btn-tamper");
    box.hidden = false;
    dl.innerHTML = "";

    const revText = res.revMeta?.live
      ? `Fleet revocation registry fetched (Epoch ${res.revMeta.epoch} • ${res.revMeta.count} entries marked revoked). Check registry age before relying.`
      : "Fleet revocation registry unavailable. Current revocations were not checked.";
    $("rev-status").textContent = revText;

    if (res.authentic) {
      const isExp = res.status === "AUTHENTIC_BUT_EXPIRED";
      const isFut = res.status === "AUTHENTIC_FUTURE_CLOCK";
      box.dataset.state = (isExp || isFut) ? "warn" : "valid";
      badge.textContent = isExp
        ? "AUTHENTIC • EXPIRED (>7 DAYS)"
        : (isFut ? "⚠ AUTHENTIC • FUTURE CLOCK SKEW" : "✓ AUTHENTIC SILICON OATH CERTIFICATE");
      title.textContent = `${res.model} — ${res.score} (${res.verdict})`;
      sub.textContent = `${res.freshNote} Verified locally against Silicon Oath Root Key (${res.cryptoTier}).`;
      const isAndroid = res.platform === "ANDROID";
      const rows = [
        ["Certificate Seal", res.seal],
        ["Crypto Proof", res.cryptoTier],
        ["Platform / OS", `${isAndroid ? "Android" : "Apple iOS"} ${res.os}`],
        ["Hardware Score", `${res.score} (${res.verdict})`],
        ["Battery Health", isAndroid ? `${res.battery} | Cycles/Info: ${res.cycles}` : `${res.battery}% (${res.cycles} cycles)`],
        [isAndroid ? "Knox & Hardware DNA" : "Origin & Hardware DNA", res.origin],
        [isAndroid ? "PayGo / MDM Status" : "Region / SIM", res.region],
        ["Issuing Station", res.station],
        ["Issued At", res.issuedUtc],
      ];
      for (const [k, v] of rows) {
        const div = document.createElement("div");
        const dt = document.createElement("dt");
        const dd = document.createElement("dd");
        dt.textContent = k;
        dd.textContent = v;
        div.append(dt, dd);
        dl.append(div);
      }
      tamperBtn.hidden = false;
      tamperBtn.dataset.origToken = res.token;
    } else {
      box.dataset.state = res.status === "DEMO_SAMPLE" ? "warn" : "invalid";
      badge.textContent = res.status === "DEMO_SAMPLE" ? "⚠ SHOWROOM DEMO SAMPLE ONLY" : `✕ ${res.status || "VERIFICATION FAILED"}`;
      title.textContent = res.status === "REVOKED_STATION" ? "Issuing Station Revoked" : (res.status === "DEMO_SAMPLE" ? "Not Valid for Real Purchase" : "Certificate Rejected");
      sub.textContent = res.error || "Cryptographic verification failed.";
      tamperBtn.hidden = true;
    }
  }

  async function runVerify(inputStr) {
    const val = String(inputStr || "").trim();
    if (!val) return;
    $("token-input").value = val;
    const res = await verifyCertificate(val);
    renderResult(res);
  }

  window.addEventListener("DOMContentLoaded", () => {
    $("btn-verify").addEventListener("click", () => runVerify($("token-input").value));
    $("btn-clear").addEventListener("click", () => {
      $("token-input").value = "";
      $("result-card").hidden = true;
      history.replaceState(null, "", location.pathname);
    });
    $("btn-tamper").addEventListener("click", () => {
      const orig = $("btn-tamper").dataset.origToken || "";
      if (!orig) return;
      const parts = orig.split("|");
      if (parts.length >= 14) {
        parts[4] = "100/100";
        parts[6] = "99.9";
        runVerify(parts.join("|"));
      }
    });

    if (location.hash && location.hash.length > 12) {
      const fromHash = decodeURIComponent(location.hash.slice(1));
      runVerify(fromHash);
    }
  });
})();
