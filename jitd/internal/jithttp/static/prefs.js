// Display preferences: dark or light theme and text size (S|M|L), kept in
// this browser only. Loaded without defer from <head>, so the choice is on
// <html> before the page paints and a reload does not flash the other theme.
(() => {
  const root = document.documentElement;
  const get = (k) => { try { return localStorage.getItem(k); } catch (e) { return null; } };
  const put = (k, v) => { try { localStorage.setItem(k, v); } catch (e) { /* private mode: this page only */ } };
  const dark = matchMedia("(prefers-color-scheme: dark)");
  const theme = () => get("jit-theme") || (dark.matches ? "dark" : "light");
  const apply = () => {
    root.dataset.theme = theme();
    root.dataset.size = get("jit-size") || "m";
    const t = document.querySelector(".prefs .theme");
    if (t) {
      const isDark = root.dataset.theme === "dark";
      t.setAttribute("aria-pressed", String(isDark));
      t.title = isDark ? "Switch to the light theme" : "Switch to the dark theme";
    }
    document.querySelectorAll(".prefs [data-size]").forEach((b) => {
      b.setAttribute("aria-pressed", String(b.dataset.size === root.dataset.size));
    });
  };
  apply();
  // Following the system until someone picks a theme here.
  dark.addEventListener("change", apply);
  document.addEventListener("DOMContentLoaded", apply);
  document.addEventListener("click", (ev) => {
    const t = ev.target.closest(".prefs .theme");
    if (t) { put("jit-theme", root.dataset.theme === "dark" ? "light" : "dark"); apply(); return; }
    const s = ev.target.closest(".prefs [data-size]");
    if (s) { put("jit-size", s.dataset.size); apply(); }
  });
})();
