// demo/shopapp.js — a realistic (simplified) SPA bundle for the walkthrough.
// Imagine you pulled this off a target with `jscope fetch`.

const API = "https://api.shoply.io" + "/v2";        // split string (deobfuscated)

// ---- API layer ----------------------------------------------------------
async function getProduct(id) {
  return fetch(`${API}/products/${id}`);
}

async function search(q, page) {
  return axios.get(`${API}/search?q=${q}&page=${page}&limit=20`);
}

function checkout(cart) {
  return fetch(`${API}/orders`, {
    method: "POST",
    body: JSON.stringify({ items: cart.items, coupon: cart.coupon }),
  });
}

const livePrices = new WebSocket("wss://rt.shoply.io/prices");

// ---- config (shipped to the browser) -----------------------------------
const config = {
  stripePublic: "pk_live_51JmE9xExamplePublishableKeyABCDEFG",   // public — OK
  analyticsWriteKey: "sk_live_9d8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b",  // LEAK
};

// ---- client-side routing ------------------------------------------------
const routes = [
  { path: "/", element: Home },
  { path: "/product/:id", element: Product },
  {
    path: "/admin",
    element: AdminLayout,
    children: [
      { path: "orders", element: Orders },
      { path: "users/:id/edit", element: EditUser },
    ],
  },
];

// ---- feature: share widget (has a bug) ---------------------------------
function renderShareBox() {
  const params = new URLSearchParams(location.search);
  const note = params.get("note");
  document.getElementById("share").innerHTML = note;   // BUG: DOM XSS
}

// ---- feature: post-login redirect (has a bug) --------------------------
function afterLogin() {
  const dest = new URLSearchParams(location.search).get("next");
  location.href = dest;                                 // BUG: open redirect
}

// ---- feature: cross-window messaging (has a bug) -----------------------
window.addEventListener("message", function (e) {
  const box = document.getElementById("preview");
  box.innerHTML = e.data.html;                          // BUG: XSS via postMessage
});
