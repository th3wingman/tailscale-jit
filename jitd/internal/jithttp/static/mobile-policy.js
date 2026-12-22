// Deployment-wide Android approval unlock policy: admin-only, same-origin.
(() => {
  const form = document.getElementById("policy-form");
  if (!form) return;
  const state = document.getElementById("policy-state");
  const save = document.getElementById("policy-save");
  const radios = [...form.querySelectorAll("input[name=auth_policy]")];
  let current = null;
  let uncertain = false; // after a failed POST: shown value is not known to be durable; allow an explicit retry
  let busy = false;      // a request or reconcile is in flight: no overlapping saves
  const label = (p) => (p === "biometric" ? "strong biometric only" : "screen lock");
  const say = (t, bad) => { state.textContent = t; state.className = "small " + (bad ? "warn" : "muted"); };
  const lock = (on) => { busy = on; save.disabled = on; radios.forEach((r) => { r.disabled = on; }); };
  const call = async (post, body) => {
    const res = await fetch("/api/mobile/auth-policy", {
      method: post ? "POST" : "GET", mode: "same-origin", redirect: "error", cache: "no-store",
      headers: post ? { "X-JIT-Mobile": "1", "Content-Type": "application/json" } : {},
      body: post ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) throw new Error(String(res.status));
    const j = await res.json();
    if (!j || (j.auth_policy !== "screen_lock" && j.auth_policy !== "biometric")) throw new Error("bad response");
    return j.auth_policy;
  };
  const select = () => radios.forEach((r) => { r.checked = r.value === current; });
  const show = () => { select(); say("Current: " + label(current), false); };
  // After any failed save, read the active policy back. The server reports its
  // in-memory value, which a failed save can already have changed without it
  // being durable, so nothing here is called saved until a POST succeeds:
  // the form always stays open for an explicit retry. Save and the choices
  // are disabled during the read.
  const reconcile = async (why) => {
    uncertain = true;
    say("Could not confirm the save (" + why + "). Checking the active policy…", true);
    try {
      current = await call(false);
      select();
      say("Active policy: " + label(current) + ". We could not confirm the save. This change may not survive a restart. Choose the policy you want and save again to retry.", true);
    } catch (e) {
      say("Could not confirm the save. The active policy could not be read. Choose the policy you want and save again to retry.", true);
    }
    lock(false);
  };
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (busy) return;
    const want = (radios.find((r) => r.checked) || {}).value;
    if (!want || want === current && !uncertain) { say("No change.", false); return; }
    const msg = want === "biometric"
      ? "Require strong biometric only? This signs out phones paired under screen lock now: they are revoked, disconnected and must pair again. Unused pairing codes are cancelled."
      : "Allow screen lock? This weakens the requirement: a device PIN, pattern or password will be enough, as well as a strong biometric. Unused pairing codes are cancelled. The phone app enforces this; the server cannot verify the phone's lock.";
    if (!confirm(msg)) return;
    lock(true);
    say("Saving…", false);
    let saved;
    try {
      saved = await call(true, { auth_policy: want, confirm: true });
    } catch (e) {
      await reconcile(/^\d+$/.test(e.message) ? "server answered " + e.message : "no usable reply");
      return;
    }
    current = saved; // from the server reply
    uncertain = false;
    lock(false);
    show();
    say("Saved. Current: " + label(current), false);
  });
  lock(true);
  call(false).then((p) => { current = p; lock(false); show(); }, () => { say("Could not load the policy. Reload the page to retry.", true); });
})();
