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

// approve touches one of the user's keys for one act: begin is what the
// server answered for it ({ceremony, publicKey}), with a challenge that
// commits to that act alone. A fresh session approves nothing (spec §3a).
async function approve(begin) {
  const cred = await navigator.credentials.get({ publicKey: requestOptions(begin.publicKey) });
  return { ceremony: begin.ceremony, credential: encodeAssertion(cred) };
}

// safeNext mirrors the server's check (web.go safeNext): one of this
// site's pages as an absolute path. Control bytes, DEL and backslashes are
// refused outright, since URL parsing drops or rewrites them ("/\t/x" is
// "//x").
const nextPaths = ["/home", "/device", "/ssh-approve", "/midway/authorize"];
function safeNext(next) {
  if (!next || !next.startsWith("/") || next.startsWith("//") || /[\u0000-\u001f\u007f\\]/.test(next)) return "/home";
  const u = new URL(next, window.location.origin);
  if (u.origin !== window.location.origin || !nextPaths.includes(u.pathname)) return "/home";
  return next;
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
        window.location.assign(safeNext(signin.dataset.next));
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
        const begin = await api("/api/keys/begin", {});
        status("Touch a security key you already have, to approve adding one…");
        const approval = await approve(begin.approval);
        status("Touch the new security key…");
        const cred = await navigator.credentials.create({ publicKey: creationOptions(begin.publicKey) });
        await api("/api/keys/finish", {
          ceremony: begin.ceremony,
          credential: encodeAttestation(cred),
          nickname: document.getElementById("nickname").value.trim(),
          approval,
        });
        window.location.reload();
      });
    });
  }

  const keys = document.getElementById("keys");
  if (keys) setUpKeys(keys);
  const devices = document.getElementById("devices");
  if (devices) setUpDevices(devices);

  const device = document.getElementById("device");
  const codeForm = document.getElementById("device-code");
  if (device && codeForm) {
    // The user types the code shown on the device (never taken from the
    // link), then sees what it would enroll before approving.
    codeForm.addEventListener("submit", (e) => {
      e.preventDefault();
      withButton(document.getElementById("lookup-button"), async () => {
        status("");
        const info = await api("/api/device/lookup", { code: document.getElementById("user-code").value });
        device.dataset.code = info.code;
        document.getElementById("enroll-code").textContent = info.code;
        document.getElementById("enroll-name").textContent = info.name;
        document.getElementById("enroll-tranche").textContent = info.tranche;
        document.getElementById("enroll-system").textContent = info.system;
        document.getElementById("enroll-remote").textContent = `${info.remote} at ${new Date(info.created).toLocaleString()}`;
        const warn = document.getElementById("ip-warning");
        warn.hidden = info.sameNetwork;
        warn.textContent = info.sameNetwork ? "" :
          `This request came from ${info.remote}, but your browser is connecting from ${info.browser}. ` +
          "That is expected only if the device is on another network (a cloud server, for example). " +
          "If you didn't just run subspace up on a device yourself, deny it.";
        codeForm.hidden = true;
        device.hidden = false;
      });
    });
    // The touch signs a challenge the server made for this request alone.
    device.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!supported()) return;
      withButton(document.getElementById("approve-button"), async () => {
        status("Touch your security key to approve…");
        const code = device.dataset.code;
        const approval = await approve(await api("/api/device/approve/begin", { code }));
        const res = await api("/api/device/approve", { code, ...approval });
        device.querySelectorAll("button").forEach((b) => b.remove());
        status(res.ip
          ? `Approved: ${res.node} is enrolled with address ${res.ip}. You can close this page.`
          : `Approved: relay ${res.node} is enrolled (disabled until configured with hyperspace relay set). You can close this page.`);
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
    // The touch signs a challenge the server made for this login alone:
    // it is not a sign-in, and approves nothing else.
    sshForm.addEventListener("submit", (e) => {
      e.preventDefault();
      if (!supported()) return;
      withButton(document.getElementById("ssh-approve-button"), async () => {
        status("Touch your security key to approve…");
        const id = sshForm.dataset.id;
        const begin = await api("/api/ssh/approve/begin", { id });
        const cred = await navigator.credentials.get({ publicKey: requestOptions(begin.publicKey) });
        await api("/api/ssh/approve", { id, ceremony: begin.ceremony, credential: encodeAssertion(cred) });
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

// Renaming one's own devices on the account page: a key touch made for
// this device and this name approves it (spec §3a). The controls are
// hidden in the HTML and shown here, like the keys'.
function setUpDevices(table) {
  table.querySelectorAll(".device-actions").forEach((el) => { el.hidden = false; });
  table.querySelectorAll("tbody tr[data-node-id]").forEach((row) => {
    const id = row.dataset.nodeId;
    const button = row.querySelector(".node-rename");
    const form = row.querySelector("form.node-rename-form");
    if (!button || !form) return;
    const name = row.querySelector(".node-name");
    const input = form.querySelector("input");
    const editing = (on) => {
      form.hidden = !on;
      name.hidden = on;
      if (on) input.focus();
    };
    button.addEventListener("click", () => editing(form.hidden));
    form.querySelector(".rename-cancel").addEventListener("click", () => {
      input.value = row.dataset.nodeName;
      editing(false);
    });
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const next = input.value.trim().toLowerCase();
      if (next === row.dataset.nodeName) {
        editing(false);
        return;
      }
      if (!supported()) return;
      withButton(form.querySelector("button[type=submit]"), async () => {
        status("Touch your security key to confirm…");
        const approval = await approve(await api("/api/nodes/rename/begin", { id, name: next }));
        const res = await api("/api/nodes/rename", { id, name: next, ...approval });
        name.textContent = res.name;
        row.dataset.nodeName = res.name;
        input.value = res.name;
        editing(false);
        status(`${res.old} is now ${res.name}. It renews its certificate by itself.`);
      });
    });
  });
}

// Rename, reorder and remove on the account page. The controls are hidden
// in the HTML and shown here, so without JavaScript there are no dead
// buttons.
function setUpKeys(table) {
  const rows = () => Array.from(table.querySelectorAll("tbody tr[data-key-id]"));
  table.querySelectorAll(".key-actions").forEach((el) => { el.hidden = false; });
  const all = rows();
  all.forEach((row, i) => {
    const id = row.dataset.keyId;
    const name = row.querySelector(".key-name");
    const form = row.querySelector("form.rename");
    const input = form.querySelector("input");
    const up = row.querySelector(".key-up");
    const down = row.querySelector(".key-down");
    up.disabled = i === 0;
    down.disabled = i === all.length - 1;

    const editing = (on) => {
      form.hidden = !on;
      name.hidden = on;
      if (on) input.focus();
    };
    row.querySelector(".key-rename").addEventListener("click", () => editing(form.hidden));
    form.querySelector(".rename-cancel").addEventListener("click", () => editing(false));
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      withButton(form.querySelector("button[type=submit]"), async () => {
        const res = await api("/api/keys/rename", { id, nickname: input.value.trim() });
        name.textContent = res.label;
        row.dataset.keyLabel = res.label;
        editing(false);
        status(`Renamed to ${res.label}.`);
      });
    });

    const move = (button, delta) =>
      withButton(button, async () => {
        const ids = rows().map((r) => r.dataset.keyId);
        const at = ids.indexOf(id);
        [ids[at], ids[at + delta]] = [ids[at + delta], ids[at]];
        await api("/api/keys/reorder", { ids });
        window.location.reload();
      });
    up.addEventListener("click", () => move(up, -1));
    down.addEventListener("click", () => move(down, 1));

    const remove = row.querySelector(".key-remove");
    remove.addEventListener("click", () => {
      const label = row.dataset.keyLabel;
      if (!window.confirm(`Remove ${label}? It will no longer be able to sign in. You will touch a security key to confirm.`)) return;
      if (!supported()) return;
      withButton(remove, async () => {
        status("Touch your security key to confirm…");
        const approval = await approve(await api("/api/keys/remove/begin", { id }));
        const res = await api("/api/keys/remove", { id, ...approval });
        if (res.signedOut) {
          window.location.assign("/");
          return;
        }
        window.location.reload();
      });
    });
  });
}
