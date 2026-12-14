/**
 * Admin login gate. The session itself is an HttpOnly cookie set by the backend,
 * so the secret and the token are never stored by this page.
 */

import { fetchSession, login, logout, UNAUTHORIZED_EVENT } from "./api.js";

// dashboard.js keeps full burner keys here; they must not outlive an explicit logout.
const RAW_KEYS_STORAGE = "burner:rawKeys";

export async function requireLogin() {
  const gate = document.getElementById("loginGate");
  const form = document.getElementById("loginForm");
  const input = document.getElementById("loginSecret");
  const error = document.getElementById("loginError");
  const logoutBtn = document.getElementById("logoutBtn");

  let signedIn;
  const firstSession = new Promise((resolve) => {
    signedIn = resolve;
  });

  function showGate() {
    if (!gate.hidden) return;
    gate.hidden = false;
    logoutBtn.hidden = true;
    input.focus();
  }

  function enter() {
    gate.hidden = true;
    logoutBtn.hidden = false;
    input.value = "";
    error.hidden = true;
    signedIn();
    // Refresh the panel after signing in again on an expired session.
    window.dispatchEvent(new CustomEvent("burner:activity"));
  }

  window.addEventListener(UNAUTHORIZED_EVENT, showGate);

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    error.hidden = true;
    try {
      await login(input.value);
      await fetchSession(); // fails if the browser did not keep the cookie
      enter();
    } catch (err) {
      error.textContent =
        err.status === 429
          ? "Çok fazla deneme. Biraz bekleyip tekrar deneyin."
          : err.status === 401
            ? "Giriş başarısız."
            : "Sunucuya ulaşılamadı.";
      error.hidden = false;
      input.select();
    }
  });

  logoutBtn.addEventListener("click", async () => {
    try {
      await logout();
    } catch (err) {
      if (err.status !== 401) {
        console.error("Logout failed:", err);
        return;
      }
    }
    try {
      localStorage.removeItem(RAW_KEYS_STORAGE);
    } catch {
      // storage unavailable: nothing was persisted
    }
    window.location.reload(); // drops keys still held in the page
  });

  try {
    await fetchSession();
    enter();
  } catch {
    showGate();
  }
  return firstSession;
}
