(() => {
  "use strict";

  const $all = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // 1. Live Fleet Registry Heartbeat (reads public ./revocations.json — zero backend)
  async function hydrateRegistryHeartbeat() {
    const pills = $all("[data-so-registry]");
    if (!pills.length) return;
    try {
      const res = await fetch(`./revocations.json?t=${Math.floor(Date.now() / 60000)}`, { cache: "no-store" });
      if (!res.ok) throw new Error("HTTP " + res.status);
      const doc = await res.json();
      const epoch = doc.authority_epoch ?? doc.base_root?.authority_epoch ?? "LIVE";
      const baseSubs = Array.isArray(doc.base_root?.subs) ? doc.base_root.subs : [];
      const topSubs = Array.isArray(doc.subs) ? doc.subs : [];
      const revoked = new Set([...baseSubs, ...topSubs]).size;
      const ttlHrs = Math.round((Number(doc.revocation_ttl_seconds) || 259200) / 3600);
      const text = `REGISTRY LIVE · EPOCH ${epoch} · ${revoked} REVOKED · ${ttlHrs}H PULSE`;
      pills.forEach(el => {
        el.dataset.state = "live";
        el.textContent = text;
      });
    } catch {
      pills.forEach(el => {
        el.dataset.state = "offline";
        el.textContent = "OFFLINE-FIRST · LOCAL CRYPTO VERIFICATION READY";
      });
    }
  }

  // 2. Bilingual Covenant Switcher (English | Kiswahili | Both)
  function initCovenantLang() {
    $all("[data-cov-root]").forEach(root => {
      const btns = $all("[data-cov-lang]", root);
      if (!btns.length) return;
      const apply = mode => {
        root.dataset.langMode = mode;
        btns.forEach(b => {
          const active = b.dataset.covLang === mode;
          b.setAttribute("aria-pressed", active ? "true" : "false");
          b.classList.toggle("is-active", active);
        });
      };
      btns.forEach(b => b.addEventListener("click", () => apply(b.dataset.covLang)));
      apply(root.dataset.langMode || "both");
    });
  }

  // 3. Interactive Seal Ring + Article Spotlight
  function initSealSpotlight() {
    $all("[data-cov-root]").forEach(root => {
      const tokens = $all("[data-seal-article]", root);
      const cards = $all("[data-article-num]", root);
      const readout = root.querySelector("[data-seal-readout]");
      if (!tokens.length || !cards.length) return;

      const select = (num, scrollIntoView = false) => {
        tokens.forEach(t => {
          const hit = t.dataset.sealArticle === num;
          t.classList.toggle("is-active", hit);
          t.setAttribute("aria-pressed", hit ? "true" : "false");
        });
        let matched = null;
        cards.forEach(c => {
          const hit = c.dataset.articleNum === num;
          c.classList.toggle("is-spotlit", hit);
          if (hit) matched = c;
        });
        if (matched && readout) {
          const title = matched.dataset.articleTitle || "";
          const proof = matched.dataset.articleProof || "";
          readout.innerHTML = "";
          const strong = document.createElement("strong");
          strong.textContent = `ARTICLE ${num} · ${title}`;
          const span = document.createElement("span");
          span.textContent = proof;
          readout.append(strong, span);
        }
        if (matched && scrollIntoView) {
          matched.scrollIntoView({ behavior: "smooth", block: "nearest" });
        }
      };

      tokens.forEach(t => {
        t.addEventListener("click", () => select(t.dataset.sealArticle, false));
      });
      cards.forEach(c => {
        c.addEventListener("click", () => select(c.dataset.articleNum, false));
      });
      select("II", false);
    });
  }

  // 4. Tactile 3D Seal Tilt (subtle, respects prefers-reduced-motion)
  function initSealTilt() {
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) return;
    $all("[data-seal-tilt]").forEach(box => {
      const onMove = e => {
        const r = box.getBoundingClientRect();
        const x = (e.clientX - r.left) / r.width - 0.5;
        const y = (e.clientY - r.top) / r.height - 0.5;
        box.style.transform = `perspective(520px) rotateX(${(-y * 10).toFixed(2)}deg) rotateY(${(x * 10).toFixed(2)}deg)`;
      };
      const reset = () => {
        box.style.transform = "";
      };
      box.addEventListener("pointermove", onMove);
      box.addEventListener("pointerleave", reset);
      box.addEventListener("pointercancel", reset);
    });
  }

  // 5. Native Camera QR Scanner for verify.html (gracefully shown only when BarcodeDetector exists)
  function initQrScanner() {
    const btn = document.getElementById("btn-scan-qr");
    const box = document.getElementById("qr-scanner-box");
    const video = document.getElementById("qr-video");
    const stopBtn = document.getElementById("btn-stop-qr");
    const status = document.getElementById("qr-status");
    const input = document.getElementById("token-input");
    const verifyBtn = document.getElementById("btn-verify");
    if (!btn || !box || !video || !("BarcodeDetector" in window) || !navigator.mediaDevices?.getUserMedia) {
      return;
    }

    let stream = null;
    let rafId = 0;
    let scanning = false;

    const stop = () => {
      scanning = false;
      if (rafId) cancelAnimationFrame(rafId);
      if (stream) stream.getTracks().forEach(t => t.stop());
      stream = null;
      video.srcObject = null;
      box.hidden = true;
    };

    btn.hidden = false;
    stopBtn?.addEventListener("click", stop);

    btn.addEventListener("click", async () => {
      if (scanning) {
        stop();
        return;
      }
      try {
        const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
        stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" }, audio: false });
        video.srcObject = stream;
        await video.play();
        box.hidden = false;
        scanning = true;
        if (status) status.textContent = "Point camera at any Silicon Oath QR certificate…";

        const tick = async () => {
          if (!scanning) return;
          try {
            const codes = await detector.detect(video);
            if (codes.length && codes[0].rawValue) {
              const raw = codes[0].rawValue.trim();
              stop();
              if (input) input.value = raw;
              verifyBtn?.click();
              return;
            }
          } catch {
            // ignore transient frame errors
          }
          rafId = requestAnimationFrame(tick);
        };
        rafId = requestAnimationFrame(tick);
      } catch {
        stop();
        if (status) {
          box.hidden = false;
          status.textContent = "Camera permission declined — paste the WhatsApp certificate link below instead.";
        }
      }
    });
  }

  window.addEventListener("DOMContentLoaded", () => {
    hydrateRegistryHeartbeat();
    initCovenantLang();
    initSealSpotlight();
    initSealTilt();
    initQrScanner();
  });
})();
