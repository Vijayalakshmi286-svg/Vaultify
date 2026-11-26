/* Vaultify (browser-only). Each account's vault is one AES-256-GCM blob in localStorage.
   The key comes from your password via PBKDF2 (310,000 rounds) and is never stored. */
const $ = (s, r = document) => r.querySelector(s);
const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
const TYPES = {
  reel: "Instagram Reel",
  ig_post: "Instagram Post",
  youtube: "YouTube Video",
  social_post: "Social Media Post",
  message: "Important Message",
  link: "Website Link",
  note: "Personal Note",
  image: "Image",
};
const NO_URL = ["message", "note", "image"];
const DEF = [
  "Education",
  "Motivation",
  "Technology",
  "Entertainment",
  "Personal",
  "Important",
  "Inspiration",
];
const uid = () =>
  Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
const fmt = (t) =>
  new Date(t).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
const S = {
  user: null,
  key: null,
  data: null,
  f: { q: "", type: "", cat: "", sort: "newest", fav: false },
  fails: 0,
  lock: 0,
};

/* ---------- crypto ---------- */
const b64 = (b) => {
  const u = new Uint8Array(b);
  let s = "";
  for (let i = 0; i < u.length; i += 8192)
    s += String.fromCharCode(...u.subarray(i, i + 8192));
  return btoa(s);
};
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function derive(pw, salt) {
  const base = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(pw),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 310000, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}
async function seal(key, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(JSON.stringify(obj)),
  );
  return b64(iv) + "." + b64(ct);
}
async function open(key, str) {
  const [iv, ct] = str.split(".");
  return JSON.parse(
    new TextDecoder().decode(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: unb64(iv) },
        key,
        unb64(ct),
      ),
    ),
  );
}
const users = () => JSON.parse(localStorage.getItem("vf_users") || "{}");
const dkey = (u) => "vf_data_" + u.toLowerCase();
const save = async () =>
  localStorage.setItem(dkey(S.user.username), await seal(S.key, S.data));

/* ---------- helpers ---------- */
function toast(m, kind = "success") {
  const t = document.createElement("div");
  t.className = "toast " + kind;
  t.textContent = m;
  $("#toasts").append(t);
  setTimeout(() => t.remove(), 5000);
}
const okUrl = (u) => {
  try {
    return ["http:", "https:"].includes(new URL(u).protocol);
  } catch {
    return false;
  }
};
const strong = (p) =>
  p.length >= 8 && /[a-z]/.test(p) && /[A-Z]/.test(p) && /\d/.test(p);
function detect(u) {
  u = (u || "").toLowerCase();
  if (u.includes("instagram.com/reel")) return "reel";
  if (u.includes("instagram.com")) return "ig_post";
  if (/youtube\.com|youtu\.be/.test(u)) return "youtube";
  if (
    /twitter\.com|x\.com|facebook\.com|linkedin\.com|threads\.net|reddit\.com/.test(
      u,
    )
  )
    return "social_post";
  return u ? "link" : "note";
}
const item = (id) => S.data.items.find((i) => i.id === id);
const catName = (id) => (S.data.cats.find((c) => c.id === id) || {}).name || "";
const shrink = (file) =>
  new Promise((res, rej) => {
    if (file.size > 8 * 1024 * 1024)
  return rej("Image is larger than 8 MB. Choose a smaller image.");
    if (!/^image\/(png|jpe?g|gif|webp)$/.test(file.type))
      return rej("Images must be PNG, JPG, GIF or WebP.");
    const r = new FileReader();
    r.onload = () => {
      const im = new Image();
      im.onload = () => {
        const k = Math.min(1, 900 / Math.max(im.width, im.height)),
          c = document.createElement("canvas");
        c.width = im.width * k;
        c.height = im.height * k;
        c.getContext("2d").drawImage(im, 0, 0, c.width, c.height);
        res(c.toDataURL("image/jpeg", 0.8));
      };
      im.onerror = () => rej("Could not read that image.");
      im.src = r.result;
    };
    r.readAsDataURL(file);
  });

/* ---------- views ---------- */
const logo = `<a class="logo" href="#/"><svg width="30" height="30" viewBox="0 0 32 32"><rect width="32" height="32" rx="9" fill="#7C3AED"/><circle cx="16" cy="16" r="6.5" fill="none" stroke="#fff" stroke-width="3"/><path d="M16 9.5v3M22.5 16h-3" stroke="#fff" stroke-width="2.5" stroke-linecap="round"/></svg>Vaultify</a>`;
const pwField = (name, id, ac) =>
  `<div class="pw"><input type="password" name="${name}" id="${id}" required autocomplete="${ac}"><button type="button" class="toggle" data-act="toggle" data-target="${id}">Show</button></div>`;

function landing() {
  return `<div class="landing"><header class="nav">${logo}<div><a class="btn ghost" href="#/login">Login</a> <a class="btn" href="#/register">Get Started</a></div></header>
  <section class="hero"><div><h1>Your Memories. Your Links. Your Private Vault.</h1>
  <p class="lead">Vaultify keeps the reels, posts, messages and notes you care about in one place. Everything is encrypted in your browser with your password before it is stored.</p>
  <div class="cta"><a class="btn big" href="#/register">Get Started</a><a class="btn ghost big" href="#/login">Login</a></div>
  <p class="muted small">Vaultify saves links and your own notes. It does not download protected content, so the original may disappear if the platform removes it.</p></div>
  <svg class="art" viewBox="0 0 360 320" aria-hidden="true"><defs><linearGradient id="g" x1="0" x2="1" y1="0" y2="1"><stop stop-color="#A78BFA"/><stop offset="1" stop-color="#7C3AED"/></linearGradient></defs>
  <rect x="40" y="50" width="280" height="230" rx="28" fill="#1E293B" stroke="#A78BFA" stroke-opacity=".5" stroke-width="2"/><circle cx="180" cy="165" r="62" fill="none" stroke="url(#g)" stroke-width="12"/><circle cx="180" cy="165" r="18" fill="url(#g)"/>
  <path d="M180 103v22M180 205v22M118 165h22M220 165h22" stroke="#A78BFA" stroke-width="8" stroke-linecap="round"/><rect x="70" y="20" width="90" height="46" rx="12" fill="#7C3AED" opacity=".85"/><rect x="215" y="258" width="100" height="40" rx="12" fill="#A78BFA" opacity=".8"/></svg></section>
  <section class="features">${[
    [
      "Save anything",
      "Instagram reels and posts, YouTube videos, links, messages, notes and images.",
    ],
    [
      "Encrypted by default",
      "AES-256-GCM encryption, with the key derived from your password.",
    ],
    [
      "Find it fast",
      "Search by keyword, filter by type, category or favorites.",
    ],
    [
      "Organise your way",
      "Create categories, add tags, and move items between them.",
    ],
    [
      "Stays on your device",
      "No server and no account in the cloud. Data lives in this browser.",
    ],
    ["Delete whenever", "Remove an item or your whole account at any time."],
  ]
    .map(
      ([t, d]) =>
        `<div class="glass card"><h3>${t}</h3><p class="muted">${d}</p></div>`,
    )
    .join("")}</section>
  <footer class="pagefoot muted small">© Vaultify. Your data stays yours.</footer></div>`;
}
const registerView =
  () => `<div class="auth"><form class="glass card" id="register" novalidate>${logo}<h2>Create your vault</h2>
  <label>Full name<input name="name" required maxlength="80" autocomplete="name"></label>
  <label>Email address<input type="email" name="email" required autocomplete="email"></label>
  <label>Username<input name="username" required pattern="[A-Za-z0-9_]{3,20}" autocomplete="username"><small class="muted">3-20 letters, numbers or underscores</small></label>
  <label>Password${pwField("password", "pw", "new-password")}<div class="meter"><i id="bar"></i></div><small class="muted" id="mtxt">Use 8+ characters with upper case, lower case and a number</small></label>
  <label>Confirm password<input type="password" name="confirm" required autocomplete="new-password"></label>
  <button class="btn big full">Create account</button><p class="muted small center">Already registered? <a href="#/login">Log in</a></p></form></div>`;
const loginView =
  () => `<div class="auth"><form class="glass card" id="login">${logo}<h2>Welcome back</h2>
  <label>Email or username<input name="identifier" required autocomplete="username"></label>
  <label>Password${pwField("password", "pw", "current-password")}</label>
  <p class="small"><a href="#/forgot">Forgot password?</a></p><button class="btn big full">Log in</button><p class="muted small center">New here? <a href="#/register">Create an account</a></p></form></div>`;
  
const forgotView = () => `
<div class="auth">
<form class="glass card" id="resetvault">
${logo}

<h2>Reset an inaccessible vault</h2>

<p class="muted">
Your password is used to generate your encryption key.
Vaultify cannot recover your original password.
Without it, your old saved items cannot be decrypted.
</p>

<p class="notice">
WARNING: Resetting permanently deletes your old encrypted
vault and account details from this browser.
This action cannot be undone.
</p>

<label>
Registered email address
<input type="email" name="resetEmail" required>
</label>

<label>
Registered username
<input name="resetUsername"
pattern="[A-Za-z0-9_]{3,20}" required>
</label>

<label class="check reset-check">
<input type="checkbox" name="confirmReset" required>
I understand that my old vault will be permanently erased.
</label>

<button class="btn danger big full">
Permanently erase vault and account
</button>

<p class="muted small center">
<a href="#/login">Back to login</a>
</p>

</form>
</div>`;

const NAV = [
  ["dashboard", "Dashboard"],
  ["vault", "My Vault"],
  ["add", "Add item"],
  ["categories", "Categories"],
  ["security", "Security & privacy"],
];
const shell = (
  route,
  html,
) => `<div class="shell"><header class="topbar">${logo}<button class="menu" data-act="menu" aria-label="Open menu">☰</button></header>
  <aside class="sidebar" id="side"><div class="side-logo">${logo}</div><nav>${NAV.map(([r, l]) => `<a href="#/${r}" class="${route === r ? "active" : ""}">${l}</a>`).join("")}</nav>
  <div class="sidefoot"><span>@${esc(S.user.username)}</span><button class="btn ghost sm" data-act="logout">Log out</button></div></aside><main class="content">${html}</main></div>`;
const card = (
  i,
) => `<article class="card glass item"><div class="top"><span class="chip type">${TYPES[i.type]}</span><button class="star ${i.fav ? "on" : ""}" data-act="fav" data-id="${i.id}" aria-label="Toggle favorite">★</button></div>
  <h3>${esc(i.title)}</h3><p class="muted clamp">${esc(i.desc || i.url || "No description")}</p>
  <div class="tags">${catName(i.cat) ? `<span class="chip cat">${esc(catName(i.cat))}</span>` : ""}${i.tags.map((t) => `<span class="chip">#${esc(t)}</span>`).join("")}</div>
  <div class="foot"><small class="muted">Saved ${fmt(i.created)}</small><div class="actions"><a class="btn sm" href="#/item/${i.id}">View</a><a class="btn ghost sm" href="#/edit/${i.id}">Edit</a><button class="btn danger sm" data-act="del" data-id="${i.id}">Delete</button></div></div></article>`;
const emptyBox = (msg) =>
  `<div class="glass card empty"><p>${msg}</p><a class="btn" href="#/add">Add new item</a></div>`;

function dashboard() {
  const it = S.data.items,
    n = (...t) => it.filter((i) => t.includes(i.type)).length;
  const stats = [
    ["Total saved", it.length],
    ["Reels", n("reel")],
    ["Posts", n("ig_post", "social_post")],
    ["Messages", n("message")],
    ["Links", n("link", "youtube")],
    ["Notes", n("note")],
  ];
  return shell(
    "dashboard",
    `<div class="head"><div><h1>Welcome, ${esc(S.user.username)}</h1><p class="muted">Here is what is in your vault.</p></div><a class="btn" href="#/add">Add new item</a></div>
  <form class="search" id="dsearch"><input name="q" placeholder="Search titles, notes, links and tags" aria-label="Search"><button class="btn">Search</button></form>
  <div class="stats">${stats.map(([l, v]) => `<div class="glass card stat"><b>${v}</b><span class="muted">${l}</span></div>`).join("")}</div>
  <div class="filters"><a class="chip" href="#/vault" data-act="clear">All</a>${Object.entries(
    TYPES,
  )
    .map(
      ([k, v]) =>
        `<a class="chip" href="#/vault" data-act="ftype" data-id="${k}">${v}</a>`,
    )
    .join(
      "",
    )}${S.data.cats.map((c) => `<a class="chip cat" href="#/vault" data-act="fcat" data-id="${c.id}">${esc(c.name)}</a>`).join("")}</div>
  <h2>Recently saved</h2>${it.length ? `<div class="grid">${it.slice(0, 6).map(card).join("")}</div>` : emptyBox("Your vault is empty. Save your first reel, link or note.")}`,
  );
}
function vault() {
  const f = S.f,
    opt = (v, l, sel) =>
      `<option value="${v}" ${sel ? "selected" : ""}>${l}</option>`;
  return shell(
    "vault",
    `<div class="head"><h1>My Vault</h1><a class="btn" href="#/add">Add new item</a></div>
  <div class="glass card filterbar"><input id="fq" value="${esc(f.q)}" placeholder="Search keywords" aria-label="Search">
  <select id="ft" aria-label="Type">${opt("", "All types")}${Object.entries(
    TYPES,
  )
    .map(([k, v]) => opt(k, v, f.type === k))
    .join("")}</select>
  <select id="fc" aria-label="Category">${opt("", "All categories")}${S.data.cats.map((c) => opt(c.id, esc(c.name), f.cat === c.id)).join("")}</select>
  <select id="fs" aria-label="Sort">${opt("newest", "Newest first", f.sort === "newest")}${opt("oldest", "Oldest first", f.sort === "oldest")}${opt("title", "Title A-Z", f.sort === "title")}</select>
  <label class="check"><input type="checkbox" id="ff" ${f.fav ? "checked" : ""}> Favorites</label></div><div id="list"></div>`,
  );
}
function fillList() {
  const f = S.f,
    q = f.q.toLowerCase();
  let a = S.data.items.filter(
    (i) =>
      (!f.type || i.type === f.type) &&
      (!f.cat || i.cat === f.cat) &&
      (!f.fav || i.fav) &&
      (!q ||
        [i.title, i.desc, i.url, i.tags.join(" ")]
          .join(" ")
          .toLowerCase()
          .includes(q)),
  );
  if (f.sort === "oldest") a.reverse();
  if (f.sort === "title") a.sort((x, y) => x.title.localeCompare(y.title));
  $("#list").innerHTML = a.length
    ? `<div class="grid">${a.map(card).join("")}</div>`
    : emptyBox("No items match. Clear the filters or save something new.");
}
function form(i = {}) {
  const ed = !!i.id,
    opt = (v, l, s) =>
      `<option value="${v}" ${s ? "selected" : ""}>${l}</option>`;
  return shell(
    ed ? "vault" : "add",
    `<h1>${ed ? "Edit item" : "Save content"}</h1>
  <p class="notice">Vaultify stores the link and your own notes. It does not download protected content, so the original may become unavailable if the platform removes it.</p>
  <form class="glass card form" id="item" data-id="${i.id || ""}">
  <label>Content URL <small class="muted">(for reels, posts, videos and links)</small><input name="url" id="url" value="${esc(i.url)}" placeholder="https://"></label>
  <label>Content type <small class="muted" id="det"></small><select name="type" id="ctype">${Object.entries(
    TYPES,
  )
    .map(([k, v]) => opt(k, v, i.type === k))
    .join("")}</select></label>
  <label>Title<input name="title" required maxlength="150" value="${esc(i.title)}"></label>
  <label>Description or message<textarea name="desc" rows="5">${esc(i.desc)}</textarea></label>
  <div class="row"><label>Category<select name="cat">${opt("", "Uncategorised")}${S.data.cats.map((c) => opt(c.id, esc(c.name), i.cat === c.id)).join("")}</select></label>
  <label>Tags <small class="muted">comma separated</small><input name="tags" value="${esc((i.tags || []).join(", "))}"></label></div>
  <label>
  Image
  <small class="muted">
    Optional. PNG, JPG, GIF or WebP. Maximum size: 8 MB.
  </small>
  <input
    type="file"
    name="image"
    id="imageInput"
    accept="image/png,image/jpeg,image/gif,image/webp"
  >
  <small class="muted" id="imageHelp">
    A preview will appear here before you save.
  </small>
  <img
    id="imagePreview"
    class="image-preview"
    alt="Selected image preview"
    hidden
  >
</label>
  <label class="check"><input type="checkbox" name="fav" ${i.fav ? "checked" : ""}> Mark as favorite</label><br>
  <div class="actions"><button class="btn big">${ed ? "Save changes" : "Save to vault"}</button><a class="btn ghost big" href="#/vault">Cancel</a></div></form>`,
  );
}
function detail(i) {
  return shell(
    "vault",
    `<a class="muted" href="#/vault">← My Vault</a><article class="glass card detail"><div class="top"><span class="chip type">${TYPES[i.type]}</span>${catName(i.cat) ? `<span class="chip cat">${esc(catName(i.cat))}</span>` : ""}</div>
  <h1>${esc(i.title)}</h1><small class="muted">Saved ${fmt(i.created)}</small>
  ${i.url ? `<p class="wrap"><a href="${esc(i.url)}" target="_blank" rel="noopener noreferrer nofollow">${esc(i.url)}</a> <button class="btn ghost sm" data-act="copy" data-id="${i.id}">Copy link</button></p><p class="notice">Only the link is saved. If the platform removes the original, it may no longer open.</p>` : ""}
  ${i.desc ? `<p class="body">${esc(i.desc)}</p>` : ""}${i.img ? `<img class="preview" src="${i.img}" alt="Image for ${esc(i.title)}">` : ""}
  <div class="tags">${i.tags.map((t) => `<span class="chip">#${esc(t)}</span>`).join("")}</div>
  <div class="actions"><button class="btn ghost" data-act="fav" data-id="${i.id}">${i.fav ? "Remove favorite" : "Mark favorite"}</button><a class="btn" href="#/edit/${i.id}">Edit</a><button class="btn danger" data-act="del" data-id="${i.id}">Delete</button></div></article>`,
  );
}
function categories() {
  const cs = S.data.cats,
    it = S.data.items;
  return shell(
    "categories",
    `<h1>Categories</h1><form class="glass card filterbar" id="newcat"><input name="name" placeholder="New category, e.g. Recipes" maxlength="40" required aria-label="Category name"><button class="btn">Create category</button></form>
  <div class="grid">${cs.map((c) => `<div class="glass card"><div class="top"><h3>${esc(c.name)}</h3><span class="chip">${it.filter((i) => i.cat === c.id).length} items</span></div><div class="actions"><a class="btn sm" href="#/vault" data-act="fcat" data-id="${c.id}">Open</a><button class="btn danger sm" data-act="delcat" data-id="${c.id}">Delete</button></div></div>`).join("")}</div>
  <h2>Move items between categories</h2>${it.length ? `<div class="glass card tablewrap"><table><thead><tr><th>Item</th><th>Current</th><th>Move to</th></tr></thead><tbody>${it.map((i) => `<tr><td><a href="#/item/${i.id}">${esc(i.title)}</a></td><td>${esc(catName(i.cat) || "Uncategorised")}</td><td><select data-move="${i.id}" aria-label="Move ${esc(i.title)}"><option value="">Uncategorised</option>${cs.map((c) => `<option value="${c.id}" ${i.cat === c.id ? "selected" : ""}>${esc(c.name)}</option>`).join("")}</select></td></tr>`).join("")}</tbody></table></div>` : '<div class="glass card empty"><p>Save an item first, then organise it here.</p></div>'}`,
  );
}
const security = () =>
  shell(
    "security",
    `<h1>Security & privacy</h1><div class="grid">
  <section class="glass card"><h3>Encryption status</h3><p><span class="chip ok">Active</span></p><p class="muted">Titles, links, notes, tags and images are encrypted with AES-256-GCM before being saved. The key is derived from your password (PBKDF2, 310,000 rounds) and lives only in memory while you are logged in.</p></section>
  <section class="glass card"><h3>Session</h3><p class="muted">Logged in as <b>${esc(S.user.username)}</b> in this browser tab. Refreshing or closing the tab logs you out, because the key is never written to disk.</p><button class="btn" data-act="logout">Log out</button></section>
  <section class="glass card"><h3>Change password</h3><form id="chpw"><label>Current password<input type="password" name="cur" required autocomplete="current-password"></label><label>New password<input type="password" name="new" required autocomplete="new-password"></label><label>Confirm new password<input type="password" name="confirm" required autocomplete="new-password"></label><button class="btn">Change password</button></form></section>
  
<section class="glass card">
    <h3>Privacy and security limitations</h3>

    <p class="muted">
        Vault items including titles, links, notes, tags and images
        are encrypted using AES-256-GCM.
    </p>

    <p class="muted">
        The encryption key is derived from your password using
        PBKDF2-SHA-256 with 310,000 iterations.
        The key remains in memory while you are logged in.
    </p>

    <p class="muted">
        <strong>Account metadata:</strong>
        Your name, email, username and password salt are stored
        in browser localStorage in readable form.
        They are not encrypted.
    </p>

    <p class="muted">
        <strong>Browser security:</strong>
        LocalStorage can be accessed by JavaScript running
        on the same website origin. Malicious scripts may
        expose information.
    </p>

    <p class="muted">
        <strong>Project limitations:</strong>
        Vaultify is a browser-based educational project.
        It is not a production-grade authentication or
        cloud security service.
    </p>

    <p class="muted">
        Clearing browser site data permanently deletes
        your vault. Your password cannot be recovered.
    </p>

    <p class="muted">
        Vaultify saves links only and does not download
        social media content.
    </p>
</section>

  <section class="glass card danger-zone"><h3>Delete account</h3><p class="muted">Permanently deletes your account and all saved items from this browser.</p><form id="delacc"><label>Confirm with your password<input type="password" name="cur" required></label><button class="btn danger">Delete my account</button></form></section></div>`,
  );

/* ---------- router ---------- */
function route() {
  const [, r = "", id] = location.hash.split("/");
  const app = $("#app");
  let h;
  const authed = [
    "dashboard",
    "vault",
    "add",
    "edit",
    "item",
    "categories",
    "security",
  ];
  if (authed.includes(r) && !S.user) {
    location.hash = "#/login";
    return;
  }
  if (S.user && ["", "login", "register"].includes(r)) {
    location.hash = "#/dashboard";
    return;
  }
  if (r === "edit" || r === "item") {
    var it = item(id);
    if (!it) {
      location.hash = "#/vault";
      return;
    }
  }
  h = {
    "": landing,
    login: loginView,
    register: registerView,
    forgot: forgotView,
    dashboard,
    vault,
    add: () => form(),
    edit: () => form(it),
    item: () => detail(it),
    categories,
    security,
  }[r];
  if (!h) {
    location.hash = "#/";
    return;
  }
  app.innerHTML = h();
  if (r === "vault") fillList();
  window.scrollTo(0, 0);
}
addEventListener("hashchange", route);

/* ---------- actions ---------- */
document.addEventListener("click", async (e) => {
  const t = e.target.closest("[data-act]");
  if (!t) return;
  const a = t.dataset.act,
    id = t.dataset.id;
  if (a === "toggle") {
    const i = document.getElementById(t.dataset.target);
    i.type = i.type === "password" ? "text" : "password";
    t.textContent = i.type === "password" ? "Show" : "Hide";
  } else if (a === "menu") $("#side").classList.toggle("open");
  else if (a === "logout") {
    S.user = S.key = S.data = null;
    location.hash = "#/";
    route();
  } else if (a === "clear")
    S.f = { q: "", type: "", cat: "", sort: "newest", fav: false };
  else if (a === "ftype")
    S.f = { q: "", type: id, cat: "", sort: "newest", fav: false };
  else if (a === "fcat")
    S.f = { q: "", type: "", cat: id, sort: "newest", fav: false };
  else if (a === "copy") {
    try {
      await navigator.clipboard.writeText(item(id).url);
      t.textContent = "Copied";
    } catch {
      t.textContent = "Press Ctrl+C";
    }
    setTimeout(() => (t.textContent = "Copy link"), 1800);
  } else if (a === "fav") {
    const i = item(id);
    i.fav = !i.fav;
    await save();
    route();
  } else if (a === "del") {
    if (!confirm("Delete this item permanently?")) return;
    S.data.items = S.data.items.filter((i) => i.id !== id);
    await save();
    toast("Item deleted.");
    location.hash.startsWith("#/item") ? (location.hash = "#/vault") : route();
  } else if (a === "delcat") {
    if (!confirm("Delete this category? Its items stay in your vault.")) return;
    S.data.cats = S.data.cats.filter((c) => c.id !== id);
    S.data.items.forEach((i) => {
      if (i.cat === id) i.cat = "";
    });
    await save();
    toast("Category deleted.");
    route();
  }
});
document.addEventListener("input", (e) => {
  const t = e.target;
  if (t.id === "imageInput") {
  const file = t.files[0];
  const preview = document.getElementById("imagePreview");
  const help = document.getElementById("imageHelp");

  if (!file) {
    preview.hidden = true;
    preview.removeAttribute("src");
    return;
  }

  if (file.size > 8 * 1024 * 1024) {
    t.value = "";
    preview.hidden = true;
    preview.removeAttribute("src");
    help.textContent = "Maximum image size is 8 MB.";
    return;
  }

  if (!/^image\/(png|jpe?g|gif|webp)$/.test(file.type)) {
    t.value = "";
    preview.hidden = true;
    preview.removeAttribute("src");
    help.textContent = "Choose PNG, JPG, GIF or WebP.";
    return;
  }

  preview.src = URL.createObjectURL(file);
  preview.hidden = false;

  help.textContent =
    file.name + " - " +
    (file.size / 1024 / 1024).toFixed(2) + " MB";
}
  if (t.id === "pw" && $("#bar")) {
    const v = t.value,
      s = [
        v.length >= 8,
        /[a-z]/.test(v),
        /[A-Z]/.test(v),
        /\d/.test(v),
        /[^A-Za-z0-9]/.test(v),
        v.length >= 12,
      ].filter(Boolean).length;
    const lv = [
      ["Too weak", "#F87171"],
      ["Too weak", "#F87171"],
      ["Weak", "#FB923C"],
      ["Fair", "#FBBF24"],
      ["Good", "#A3E635"],
      ["Strong", "#4ADE80"],
      ["Very strong", "#22C55E"],
    ][v ? s : 0];
    $("#bar").style.width = (v ? (s / 6) * 100 : 0) + "%";
    $("#bar").style.background = lv[1];
    if (v) $("#mtxt").textContent = lv[0];
  }
  if (t.id === "url") {
    const u = t.value.trim();
    if (u) {
      $("#ctype").value = detect(u);
      $("#det").textContent = "(detected from link)";
    }
  }
  if (t.id === "fq") {
    S.f.q = t.value;
    fillList();
  }
});
document.addEventListener("change", async (e) => {
  const t = e.target;
  if (t.id === "ft") S.f.type = t.value;
  else if (t.id === "fc") S.f.cat = t.value;
  else if (t.id === "fs") S.f.sort = t.value;
  else if (t.id === "ff") S.f.fav = t.checked;
  if (["ft", "fc", "fs", "ff"].includes(t.id)) fillList();
  if (t.dataset.move !== undefined) {
    item(t.dataset.move).cat = t.value;
    await save();
    toast("Item moved.");
    route();
  }
});
document.addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target,
    d = new FormData(f);
  try {
    if (f.id === "register") await doRegister(d);
    else if (f.id === "login") await doLogin(d);
    else if (f.id === "resetvault") await doResetVault(d);
    else if (f.id === "item") await doItem(f, d);
    else if (f.id === "dsearch") {
      S.f = { q: d.get("q"), type: "", cat: "", sort: "newest", fav: false };
      location.hash = "#/vault";
    } else if (f.id === "newcat") {
      const n = d.get("name").trim();
      if (!n) return;
      if (S.data.cats.some((c) => c.name.toLowerCase() === n.toLowerCase()))
        return toast("You already have that category.", "error");
      S.data.cats.push({ id: uid(), name: n });
      await save();
      toast("Category created.");
      route();
    } else if (f.id === "chpw") await doChangePw(d);
    else if (f.id === "delacc") await doDelete(d);
  } catch (err) {
    toast(
      typeof err === "string"
        ? err
        : "Something went wrong. Check the browser console.",
      "error",
    );
    console.error(err);
  }
});

async function doRegister(d) {
  const name = d.get("name").trim(),
    email = d.get("email").trim().toLowerCase(),
    un = d.get("username").trim(),
    pw = d.get("password"),
    us = users();
  if (!name) throw "Enter your full name.";
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))
    throw "Enter a valid email address.";
  if (!/^[A-Za-z0-9_]{3,20}$/.test(un))
    throw "Username must be 3-20 letters, numbers or underscores.";
  if (!strong(pw))
    throw "Password needs 8+ characters with upper case, lower case and a number.";
  if (pw !== d.get("confirm")) throw "Passwords do not match.";
  if (
    Object.values(us).some(
      (u) => u.email === email || u.username.toLowerCase() === un.toLowerCase(),
    )
  )
    throw "That email or username is already registered.";
  const salt = crypto.getRandomValues(new Uint8Array(16)),
    key = await derive(pw, salt);
  localStorage.setItem(
    dkey(un),
    await seal(key, {
      items: [],
      cats: DEF.map((n) => ({ id: uid(), name: n })),
    }),
  );
  us[un.toLowerCase()] = {
    name,
    email,
    username: un,
    salt: b64(salt),
    created: Date.now(),
  };
  localStorage.setItem("vf_users", JSON.stringify(us));
  toast("Account created. Log in to open your vault.");
  location.hash = "#/login";
}


async function doLogin(d) {
  const identifier = d.get("identifier").trim().toLowerCase();
  const pw = d.get("password");
  const us = users();

  const entry = Object.entries(us).find(
    ([, u]) =>
      u.username.toLowerCase() === identifier ||
      u.email.toLowerCase() === identifier
  );

  if (!entry) {
    throw "Account not found. Check your email or username.";
  }

  const [accountKey, account] = entry;

  const key = await derive(pw, unb64(account.salt));

  let data;

  try {
    const encrypted = localStorage.getItem(dkey(account.username));

    if (!encrypted) {
      throw new Error("Vault not found.");
    }

    data = await open(key, encrypted);
  } catch {
    throw "Incorrect password. Please try again.";
  }

  S.user = account;
  S.key = key;
  S.data = data;

  S.f = {
    q: "",
    type: "",
    cat: "",
    sort: "newest",
    fav: false
  };

  S.fails = 0;
  S.lock = 0;

  toast("Login successful. Welcome to Vaultify!");

  location.hash = "#/dashboard";
}

async function doResetVault(d) {

    const email = d.get('resetEmail').trim().toLowerCase();
    const username = d.get('resetUsername').trim().toLowerCase();

    const us = users();

    const entry = Object.entries(us).find(
        ([, u]) =>
            u.email.toLowerCase() === email &&
            u.username.toLowerCase() === username
    );

    if (!entry) {
        throw 'Email address and username do not match.';
    }

    if (!d.get('confirmReset')) {
        throw 'Please confirm the permanent deletion.';
    }

    const [key, account] = entry;

    const approved = confirm(
        'FINAL WARNING!\n\n' +
        'Your entire old vault and account will be deleted.\n' +
        'All saved items will be permanently lost.\n\n' +
        'Do you want to continue?'
    );

    if (!approved) return;

    localStorage.removeItem(dkey(account.username));

    delete us[key];

    localStorage.setItem('vf_users', JSON.stringify(us));

    if (S.user &&
        S.user.username.toLowerCase() === account.username.toLowerCase()) {
        S.user = S.key = S.data = null;
    }

    toast('Old vault deleted. You can now create a new account.');

    location.hash = '#/register';
}
async function doItem(f, d) {
  const id = f.dataset.id,
    url = (d.get("url") || "").trim(),
    title = d.get("title").trim(),
    desc = d.get("desc").trim();
  let type = d.get("type");
  if (!TYPES[type]) type = detect(url);
  if (!title) throw "Give this item a title.";
  if ((!NO_URL.includes(type) && !okUrl(url)) || (url && !okUrl(url)))
    throw "Enter a full link starting with http:// or https://.";
  if (["message", "note"].includes(type) && !desc)
    throw "Write the message or note in the description.";
  const file = d.get("image");
  let img = "";
  if (file && file.size) img = await shrink(file);
  const tags = [
    ...new Set(
      d
        .get("tags")
        .split(/[,#\s]+/)
        .map((t) => t.trim().toLowerCase().slice(0, 24))
        .filter(Boolean),
    ),
  ];
  const rec = {
    title,
    url,
    type,
    desc,
    tags,
    cat: d.get("cat") || "",
    fav: !!d.get("fav"),
  };
  let it = id && item(id);
  const backup = JSON.stringify(S.data);
  if (it) Object.assign(it, rec, { img: img || it.img });
  else {
    it = { id: uid(), created: Date.now(), img, ...rec };
    S.data.items.unshift(it);
  }
  try {
    await save();
  } catch {
    S.data = JSON.parse(backup);
    throw "Browser storage is full. Delete something or use a smaller image.";
  }
  toast(id ? "Item updated." : "Saved to your vault.");
  location.hash = "#/item/" + it.id;
}
async function verify(pw) {
  try {
    await open(
      await derive(pw, unb64(S.user.salt)),
      localStorage.getItem(dkey(S.user.username)),
    );
    return true;
  } catch {
    return false;
  }
}
async function doChangePw(d) {
  if (!(await verify(d.get("cur")))) throw "Current password is incorrect.";
  if (!strong(d.get("new")) || d.get("new") !== d.get("confirm"))
    throw "New password is weak or does not match the confirmation.";
  const salt = crypto.getRandomValues(new Uint8Array(16)),
    key = await derive(d.get("new"), salt),
    us = users(),
    un = S.user.username.toLowerCase();
  localStorage.setItem(dkey(un), await seal(key, S.data));
  us[un].salt = b64(salt);
  localStorage.setItem("vf_users", JSON.stringify(us));
  S.user = us[un];
  S.key = key;
  toast("Password changed and vault re-encrypted.");
  route();
}
async function doDelete(d) {
  if (!(await verify(d.get("cur"))))
    throw "Password is incorrect. Account not deleted.";
  if (!confirm("Delete your account and all data? This cannot be undone."))
    return;
  const us = users(),
    un = S.user.username.toLowerCase();
  delete us[un];
  localStorage.setItem("vf_users", JSON.stringify(us));
  localStorage.removeItem(dkey(un));
  S.user = S.key = S.data = null;
  toast("Your account and all saved data were deleted.");
  location.hash = "#/";
  route();
}
route();
/* make installable / work offline (only on https or localhost) */
if (
  "serviceWorker" in navigator &&
  (location.protocol === "https:" || location.hostname === "localhost")
) {
  addEventListener("load", () =>
    navigator.serviceWorker.register("sw.js").catch(() => {}),
  );
}
