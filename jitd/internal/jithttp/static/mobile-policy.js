// Deployment-wide Android approval unlock policy: admin-only, same-origin.
(() => {
  const form = document.getElementById("policy-form");
  if (!form) return;
  const state = document.getElementById("policy-state");
  const save = document.getElementById("policy-save");
  const radios = [...form.querySelectorAll("input[name=auth_policy]")];
  let current = null;
  let retry = false; // after a server error the stored value may differ from what is shown
  const say = (t, bad) => { state.textContent = t; state.className = "small " + (bad ? "warn" : "muted"); };
  const call = async (post, body) => {
    const res = await fetch("/api/mobile/auth-policy", {
      method: post ? "POST" : "GET", mode: "same-origin", redirect: "error", cache: "no-store",
      headers: post ? { "X-JIT-Mobile": "1", "Content-Type": "application/json" } : {},
      body: post ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) throw new Error(String(res.status));
    const j = await res.json();
    if (j.auth_policy !== "screen_lock" && j.auth_policy !== "biometric") throw new Error("bad response");
    return j.auth_policy;
  };
  const show = () => {
    radios.forEach((r) => { r.checked = r.value === current; r.disabled = false; });
    save.disabled = false;
    say("Current: " + (current === "biometric" ? "strong biometric only" : "screen lock"), false);
  };
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const want = (radios.find((r) => r.checked) || {}).value;
    if (!want || want === current && !retry) { say("No change.", false); return; }
    const msg = want === "biometric"
      ? "Require strong biometric only? This signs out phones paired under screen lock now: they are revoked, disconnected and must pair again. Unused pairing codes are cancelled."
      : "Allow screen lock? This weakens the requirement: a device PIN, pattern or password will be enough, as well as a strong biometric. Unused pairing codes are cancelled. The phone app enforces this; the server cannot verify the phone's lock.";
    if (!confirm(msg)) return;
    save.disabled = true;
    try {
      current = await call(true, { auth_policy: want, confirm: true });
      retry = false;
      show();
      say("Saved. " + state.textContent, false); // value comes from the server reply
    } catch (e) {
      const server = /^5/.test(e.message);
      say(server ? "The change may not be saved (server error). Check the current policy before relying on it." : "Could not save the policy (" + e.message + ").", true);
      save.disabled = false;
      retry = server;
      if (server) call(false).then((p) => { current = p; radios.forEach((r) => { r.checked = r.value === current; }); }, () => {});
    }
  });
  call(false).then((p) => { current = p; show(); }, () => say("Could not load the policy.", true));
})();
