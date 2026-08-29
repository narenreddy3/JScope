// examples/api-client.js — endpoint acceptance fixture (target: 9 endpoints)
const BASE = "https://api.acme.dev";
const API = BASE + "/v3";

// axios with query params (limit, page) — status is dynamic
async function listOrders(status, limit, page) {
  return axios.get(`${API}/orders?status=${status}&limit=${limit}&page=${page}`);
}

// fetch POST
async function createUser(user) {
  return fetch(`${API}/users`, {
    method: "POST",
    body: JSON.stringify({ name: user.name, email: user.email }),
    headers: { "Content-Type": "application/json" },
  });
}

// XHR DELETE
function deleteSession(id) {
  const xhr = new XMLHttpRequest();
  xhr.open("DELETE", `${API}/sessions/${id}`);
  xhr.send();
}

// GraphQL tagged template
const ORDERS_QUERY = gql`
  query Orders {
    orders { id total }
  }
`;

// WebSocket
function connectStream() {
  return new WebSocket("wss://rt.acme.dev/stream");
}

// jQuery legacy login
function login(creds) {
  return $.ajax({ url: "/legacy/auth/login", type: "POST", data: creds });
}

// Bare URL string literals (lower-confidence "string" endpoints)
const HEALTH = "https://api.acme.dev/health";
const DOCS = "https://acme.dev/docs";
const METRICS = "/internal/metrics";
