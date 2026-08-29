// examples/config.leak.js — secrets acceptance fixture
// Target: 7 findings, 5 sensitive (github, stripe-secret, aws, basic-auth, jwt),
// 2 public (google firebase key, stripe publishable key).

// Split across two literals to exercise constant folding on secrets.
const githubToken = "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyzAB";
const stripeSecret = "sk_live_51H8xExampleSecretKey0123456789abcd";
const awsAccessKeyId = "AKIAIOSFODNN7EXAMPLE";

// basic-auth URL
const dbUrl = "postgres://admin:s3cr3tP4ss@db.internal.acme.dev:5432/main";

// expired JWT (exp 2020-09-13)
const serviceToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6InN2YyIsImV4cCI6MTYwMDAwMDAwMH0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

// Firebase web config — google-api-key here is PUBLIC by design
const firebaseConfig = {
  apiKey: "AIzaSyB1c2D3e4F5g6H7i8J9k0L1m2N3o4P5q6R",
  authDomain: "acme-app.firebaseapp.com",
  projectId: "acme-app",
  messagingSenderId: "123456789012",
};

// Stripe publishable key — PUBLIC
const stripePublishable = "pk_live_51H8xExamplePublishableKey0123456789";

// placeholder that must NOT be flagged
const example = "YOUR_API_KEY_HERE";
