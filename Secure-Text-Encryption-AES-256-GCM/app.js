"use strict";

// SecureText: AES-256-GCM with a password-derived key (PBKDF2-SHA-256).
// The encrypted JSON package contains the salt, IV, KDF settings and ciphertext.
// Passwords and plaintext are never written to browser storage.

const ITERATIONS = 600000;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const $ = (id) => document.getElementById(id);
let toastTimer;

function showToast(message, type = "success") {
  const toast = $("toast");
  toast.textContent = message;
  toast.className = `toast show ${type === "error" ? "error" : ""}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.className = "toast", 3000);
}

function bytesToBase64(bytes) {
  let binary = "";
  bytes.forEach(byte => binary += String.fromCharCode(byte));
  return btoa(binary);
}
function base64ToBytes(value) {
  if (typeof value !== "string" || !value || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
    throw new Error("Encrypted package contains invalid encoded data.");
  }
  const binary = atob(value);
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}
function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

async function deriveKey(password, salt, iterations) {
  const material = await crypto.subtle.importKey(
    "raw", encoder.encode(password), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function checkCryptoSupport() {
  if (!window.crypto || !window.crypto.subtle || !window.isSecureContext) {
    showToast("Web Crypto requires localhost or a secure HTTPS connection.", "error");
    return false;
  }
  return true;
}

function addHistory(action) {
  // Store only action and timestamp; never store text, ciphertext or password.
  const entries = JSON.parse(sessionStorage.getItem("secureTextHistory") || "[]");
  entries.unshift({ action, time: new Date().toISOString() });
  sessionStorage.setItem("secureTextHistory", JSON.stringify(entries.slice(0, 12)));
  renderHistory();
}

function renderHistory() {
  const entries = JSON.parse(sessionStorage.getItem("secureTextHistory") || "[]");
  const list = $("historyList");
  if (!entries.length) {
    list.innerHTML = '<div class="empty-state"><span>◷</span><p>No activity yet</p><small>Your recent encryption and decryption actions will appear here.</small></div>';
    return;
  }
  list.innerHTML = entries.map(item => {
    const date = new Date(item.time);
    const when = date.toLocaleDateString() + " · " + date.toLocaleTimeString([], {hour:"2-digit", minute:"2-digit"});
    return `<div class="history-item"><div class="history-type"><span class="history-bullet"></span><strong>${item.action}</strong></div><small>${when}</small></div>`;
  }).join("");
}

async function encryptMessage() {
  if (!checkCryptoSupport()) return;
  const message = $("plainText").value;
  const password = $("encryptPassword").value;
  if (!message.trim()) return showToast("Please enter a message to encrypt.", "error");
  if (!password) return showToast("Please enter a secret password.", "error");
  if (password.length < 8) return showToast("Use a password with at least 8 characters.", "error");

  const button = $("encryptBtn");
  button.disabled = true; button.textContent = "Encrypting...";
  try {
    const salt = randomBytes(16);
    const iv = randomBytes(12);
    const key = await deriveKey(password, salt, ITERATIONS);
    const encrypted = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, tagLength: 128 }, key, encoder.encode(message)
    );
    const packageData = {
      format: "SecureText",
      version: 1,
      algorithm: "AES-256-GCM",
      kdf: "PBKDF2-SHA-256",
      iterations: ITERATIONS,
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(encrypted))
    };
    $("encryptedOutput").value = JSON.stringify(packageData, null, 2);
    addHistory("Message encrypted");
    showToast("Message encrypted successfully.");
  } catch (error) {
    console.error(error);
    showToast("Encryption failed. Please try again.", "error");
  } finally {
    button.disabled = false; button.innerHTML = "<span>⌑</span> Encrypt message";
  }
}

async function decryptMessage() {
  if (!checkCryptoSupport()) return;
  const raw = $("cipherText").value.trim();
  const password = $("decryptPassword").value;
  if (!raw) return showToast("Please paste an encrypted package.", "error");
  if (!password) return showToast("Please enter the secret password.", "error");

  const button = $("decryptBtn");
  button.disabled = true; button.textContent = "Decrypting...";
  $("decryptedOutput").value = "";
  try {
    const data = JSON.parse(raw);
    if (data.format !== "SecureText" || data.version !== 1 ||
        data.algorithm !== "AES-256-GCM" || data.kdf !== "PBKDF2-SHA-256") {
      throw new Error("This is not a supported SecureText package.");
    }
    if (!Number.isInteger(data.iterations) || data.iterations < 100000 || data.iterations > 2000000) {
      throw new Error("Invalid key-derivation settings.");
    }
    const salt = base64ToBytes(data.salt);
    const iv = base64ToBytes(data.iv);
    const ciphertext = base64ToBytes(data.ciphertext);
    if (salt.length !== 16 || iv.length !== 12 || ciphertext.length < 16) {
      throw new Error("Encrypted package is incomplete or invalid.");
    }
    const key = await deriveKey(password, salt, data.iterations);
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, tagLength: 128 }, key, ciphertext
    );
    $("decryptedOutput").value = decoder.decode(decrypted);
    addHistory("Message decrypted");
    showToast("Message decrypted successfully.");
  } catch (error) {
    console.warn("Decryption did not complete:", error);
    const message = error instanceof SyntaxError
      ? "Invalid JSON. Paste the complete encrypted package."
      : "Decryption failed. Check the password and encrypted data.";
    showToast(message, "error");
  } finally {
    button.disabled = false; button.innerHTML = "<span>⌑</span> Decrypt message";
  }
}

async function copyField(id) {
  const value = $(id).value;
  if (!value) return showToast("There is no result to copy.", "error");
  try {
    await navigator.clipboard.writeText(value);
    showToast("Copied to clipboard.");
  } catch {
    $(id).focus(); $(id).select();
    showToast("Select the text and copy it manually.", "error");
  }
}
function downloadText(filename, text) {
  if (!text) return showToast("There is no result to download.", "error");
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url; link.download = filename; link.click();
  URL.revokeObjectURL(url);
}
function clearDecrypt() {
  $("cipherText").value = ""; $("decryptPassword").value = ""; $("decryptedOutput").value = "";
}
function navigate(view) {
  document.querySelectorAll(".view").forEach(section => section.classList.toggle("active", section.id === `${view}-view`));
  document.querySelectorAll(".nav-link").forEach(button => button.classList.toggle("active", button.dataset.view === view));
  if (view === "history") renderHistory();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

document.querySelectorAll("[data-view]").forEach(button => button.addEventListener("click", () => navigate(button.dataset.view)));
document.querySelectorAll("[data-go]").forEach(button => button.addEventListener("click", () => navigate(button.dataset.go)));
document.querySelectorAll("[data-toggle]").forEach(button => button.addEventListener("click", () => {
  const field = $(button.dataset.toggle);
  field.type = field.type === "password" ? "text" : "password";
  button.textContent = field.type === "password" ? "Show" : "Hide";
  button.setAttribute("aria-label", field.type === "password" ? "Show password" : "Hide password");
}));
$("encryptBtn").addEventListener("click", encryptMessage);
$("decryptBtn").addEventListener("click", decryptMessage);
$("copyEncrypted").addEventListener("click", () => copyField("encryptedOutput"));
$("copyDecrypted").addEventListener("click", () => copyField("decryptedOutput"));
$("downloadEncrypted").addEventListener("click", () => downloadText("securetext-encrypted.txt", $("encryptedOutput").value));
$("clearPlain").addEventListener("click", () => { $("plainText").value = ""; $("plainCount").textContent = "0 characters"; });
$("plainText").addEventListener("input", () => $("plainCount").textContent = `${$("plainText").value.length} characters`);
$("clearDecrypt").addEventListener("click", clearDecrypt);
$("clearHistory").addEventListener("click", () => { sessionStorage.removeItem("secureTextHistory"); renderHistory(); showToast("Activity history cleared."); });
renderHistory();
