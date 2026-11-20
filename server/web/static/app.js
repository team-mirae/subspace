// SPDX-License-Identifier: BSD-2-Clause
// hyperspace sign-in: WebAuthn ceremonies for registration, sign-in and
// adding keys. No dependencies; served with a strict CSP.
"use strict";

const b64u = {
  toBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(s + "===".slice((s.length + 3) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
  },
  fromBuf(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
};

async function api(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify(body || {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
  return data;
}

function creationOptions(o) {
  return {
    ...o,
    challenge: b64u.toBuf(o.challenge),
    user: { ...o.user, id: b64u.toBuf(o.user.id) },
    excludeCredentials: o.excludeCredentials.map((c) => ({ ...c, id: b64u.toBuf(c.id) })),
  };
}

function requestOptions(o) {
  return {
    ...o,
    challenge: b64u.toBuf(o.challenge),
    allowCredentials: o.allowCredentials.map((c) => ({ ...c, id: b64u.toBuf(c.id) })),
  };
}

function encodeAttestation(cred) {
  return {
    id: cred.id,
    rawId: b64u.fromBuf(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: b64u.fromBuf(cred.response.clientDataJSON),
      attestationObject: b64u.fromBuf(cred.response.attestationObject),
    },
  };
}

function encodeAssertion(cred) {
  return {
    id: cred.id,
    rawId: b64u.fromBuf(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: b64u.fromBuf(cred.response.clientDataJSON),
      authenticatorData: b64u.fromBuf(cred.response.authenticatorData),
      signature: b64u.fromBuf(cred.response.signature),
      userHandle: cred.response.userHandle ? b64u.fromBuf(cred.response.userHandle) : "",
    },
  };
}

function status(msg, isError) {
  const el = document.getElementById("status");
  if (!el) return;
  el.textContent = msg;
  el.classList.toggle("error", !!isError);
}

function describe(err) {
  if (err && err.name === "NotAllowedError") return "The security key prompt was cancelled or timed out.";
  if (err && err.name === "InvalidStateError") return "This security key is already registered.";
  return (err && err.message) || String(err);
}

async function withButton(button, fn) {
  button.disabled = true;
  try {
    await fn();
  } catch (err) {
    status(describe(err), true);
  } finally {
    button.disabled = false;
  }
}

function supported() {
  if (!window.PublicKeyCredential) {
    status("This browser does not support security keys (WebAuthn).", true);
    return false;
  }
  return true;
}

document.addEventListener("DOMContentLoaded", () => {
  const signin = document.getElementById("signin");
  if (signin) {
    signin.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!supported()) return;
      withButton(document.getElementById("signin-button"), async () => {
        status("Touch your security key…");
        const username = document.getElementById("username").value.trim();
        const begin = await api("/api/login/begin", { username });
        const cred = await navigator.credentials.get({ publicKey: requestOptions(begin.publicKey) });
        await api("/api/login/finish", { ceremony: begin.ceremony, credential: encodeAssertion(cred) });
        status("Signed in.");
        const next = signin.dataset.next;
        window.location.assign(next && next.startsWith("/") && !next.startsWith("//") ? next : "/home");
      });
    });
  }

  const register = document.getElementById("register");
  if (register) {
    register.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!supported()) return;
      const token = register.dataset.token;
      withButton(document.getElementById("register-button"), async () => {
        status("Touch your security key…");
        const begin = await api("/api/register/begin", { token });
        const cred = await navigator.credentials.create({ publicKey: creationOptions(begin.publicKey) });
        await api("/api/register/finish", {
          token,
          ceremony: begin.ceremony,
          credential: encodeAttestation(cred),
          nickname: document.getElementById("nickname").value.trim(),
        });
        register.querySelector("button").remove();
        status("Key registered. You can now sign in.");
        const link = document.createElement("a");
        link.href = "/";
        link.textContent = "Go to sign-in";
        link.id = "to-signin";
        register.appendChild(link);
      });
    });
  }

  const addkey = document.getElementById("addkey");
  if (addkey) {
    addkey.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!supported()) return;
      withButton(document.getElementById("addkey-button"), async () => {
        status("Touch the new security key…");
        const begin = await api("/api/keys/begin", {});
        const cred = await navigator.credentials.create({ publicKey: creationOptions(begin.publicKey) });
        await api("/api/keys/finish", {
          ceremony: begin.ceremony,
          credential: encodeAttestation(cred),
          nickname: document.getElementById("nickname").value.trim(),
        });
        window.location.reload();
      });
    });
  }

  const device = document.getElementById("device");
  if (device) {
    // Approving re-runs the sign-in ceremony first: the user touches their
    // key for this approval specifically (step-up).
    device.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!supported()) return;
      withButton(document.getElementById("approve-button"), async () => {
        status("Touch your security key to approve…");
        const begin = await api("/api/login/begin", { username: device.dataset.username });
        const cred = await navigator.credentials.get({ publicKey: requestOptions(begin.publicKey) });
        await api("/api/login/finish", { ceremony: begin.ceremony, credential: encodeAssertion(cred) });
        const res = await api("/api/device/approve", { code: device.dataset.code });
        device.querySelectorAll("button").forEach((b) => b.remove());
        status(`Approved: ${res.node} is enrolled with address ${res.ip}. You can close this page.`);
        device.dataset.done = "1";
      });
    });
    document.getElementById("deny-button").addEventListener("click", () =>
      withButton(document.getElementById("deny-button"), async () => {
        await api("/api/device/deny", { code: device.dataset.code });
        device.querySelectorAll("button").forEach((b) => b.remove());
        status("Denied. The device was not enrolled.");
      })
    );
  }

  const sshForm = document.getElementById("sshapprove");
  if (sshForm) {
    sshForm.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!supported()) return;
      withButton(document.getElementById("ssh-approve-button"), async () => {
        status("Touch your security key to approve…");
        const begin = await api("/api/login/begin", { username: sshForm.dataset.username });
        const cred = await navigator.credentials.get({ publicKey: requestOptions(begin.publicKey) });
        await api("/api/login/finish", { ceremony: begin.ceremony, credential: encodeAssertion(cred) });
        await api("/api/ssh/approve", { id: sshForm.dataset.id });
        sshForm.querySelector("button").remove();
        status("Approved. The login continues in your terminal.");
      });
    });
  }

  const logout = document.getElementById("logout");
  if (logout) {
    logout.addEventListener("click", () =>
      withButton(logout, async () => {
        await api("/api/logout", {});
        window.location.assign("/");
      })
    );
  }
});
