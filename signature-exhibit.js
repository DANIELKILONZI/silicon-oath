(() => {
  "use strict";
  // This public fixture was signed with a throwaway demonstration key.
  const publicKey = {"key_ops":["verify"],"ext":true,"kty":"EC","x":"Pk0cYGdDbYgqJnQywq7-1LiVQqombHOk-eNUlC0pTrw","y":"MKGt9FiJ0PCLMCrliw4POrusJNj21etYKM4wAgNAhEo","crv":"P-256"};
  const signature = Uint8Array.from(atob("+puoIp1Lqv//Hiw5167vnKD7nKCUPhTegrDrDWim1st+ZZJZh/D/lkmBPJuAsvkNcfEM3zBp0+u9fyuUGCutoQ=="), c => c.charCodeAt(0));
  const result = document.getElementById("sample-result");
  const display = document.getElementById("sample-display");
  const edit = document.getElementById("sample-edit");
  const reset = document.getElementById("sample-reset");
  const encoder = new TextEncoder();
  const serialize = finding => encoder.encode("response=Handset rang\ndisplay=" + finding + "\ncause=Not established");
  const subtle = globalThis.crypto?.subtle;
  const report = (state, message) => {
    result.dataset.state = state;
    result.textContent = message;
  };
  async function start() {
    if (!subtle) throw Error("Local verification unavailable");
    const key = await subtle.importKey("jwk", publicKey, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    async function check(altered) {
      const finding = altered ? "Passed display test" : "Remained dark";
      edit.disabled = reset.disabled = true;
      display.textContent = finding;
      try {
        const ok = await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, serialize(finding));
        report(ok ? "valid" : "invalid", ok ? "Signature valid. This record matches the signed sample." : "Verification failed. This record no longer matches the signed sample.");
        edit.disabled = altered;
        reset.disabled = !altered;
      } catch {
        report("error", "This browser couldn’t run the local signature check.");
      }
    }
    edit.addEventListener("click", () => check(true));
    reset.addEventListener("click", () => check(false));
    await check(false);
  }
  start().catch(() => report("error", "This browser couldn’t run the local signature check."));
})();