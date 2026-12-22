// Emergency Android access control: admin-only same-origin calls.
(() => {
  const card = document.querySelector("[data-mobile-emergency]");
  if (!card) return;
  const state = card.querySelector("#emergency-state");
  const btn = card.querySelector("#emergency-btn");
  let disabled = null;
  const call = async (path, post) => {
    const res = await fetch("/api/mobile/" + path, {
      method: post ? "POST" : "GET", mode: "same-origin", redirect: "error", cache: "no-store",
      headers: post ? { "X-JIT-Mobile": "1" } : {},
    });
    if (!res.ok) throw new Error(String(res.status));
    const j = await res.json();
    if (typeof j.disabled !== "boolean") throw new Error("bad response");
    return j.disabled;
  };
  const show = () => {
    state.textContent = disabled ? "Disabled" : "Enabled";
    state.className = "small " + (disabled ? "warn" : "muted");
    btn.textContent = disabled ? "Enable Android access" : "Disable Android access";
    btn.disabled = false;
  };
  const fail = () => {
    state.textContent = "Could not reach the control. Reload to retry.";
    state.className = "small warn";
    btn.disabled = disabled === null;
  };
  btn.addEventListener("click", async () => {
    const next = !disabled;
    const ask = next
      ? "Disable Android access now? Phones stay paired but cannot connect until access is enabled."
      : "Enable Android access? Paired phones can reconnect.";
    if (!confirm(ask)) return;
    btn.disabled = true;
    try {
      await call(next ? "disable" : "enable", true);
      disabled = await call("status", false);
      show();
    } catch (e) { fail(); }
  });
  call("status", false).then((d) => { disabled = d; show(); }, fail);
})();
