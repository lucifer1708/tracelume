#!/usr/bin/env node
// A minimal OpenID Connect provider for testing Tracelume's single sign-on.
// Not for production: it signs in whoever /next-user says, without a login page.
//
//   node tools/fake_oidc.js [port]          (default 9933)
//   curl 'localhost:9933/next-user?email=ana@example.com&groups=tracelume-admins'
//
// Tracelume:  TRACELUME_OIDC_ISSUER=http://127.0.0.1:9933 TRACELUME_OIDC_CLIENT_ID=tracelume
//         TRACELUME_OIDC_CLIENT_SECRET=s3cret TRACELUME_PUBLIC_URL=http://localhost:5080
//
// /next-user also takes tamper=nonce|aud|sig|alg|expired to send a bad ID token,
// and verified=false to send email_verified=false.

const http = require("node:http");
const crypto = require("node:crypto");

const port = Number(process.argv[2] || 9933);
const issuer = `http://127.0.0.1:${port}`;
const CLIENT_ID = process.env.CLIENT_ID || "tracelume";
const CLIENT_SECRET = process.env.CLIENT_SECRET || "s3cret";

const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const other = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
const kid = crypto.randomBytes(6).toString("hex");
const jwk = { ...publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" };

let next = { email: "sso.user@example.com", name: "SSO User", groups: [], tamper: "", verified: true };
const codes = new Map();

const b64u = (b) => Buffer.from(b).toString("base64url");
function sign(claims, { alg = "RS256", key = privateKey } = {}) {
  const head = b64u(JSON.stringify({ alg, kid, typ: "JWT" }));
  const body = b64u(JSON.stringify(claims));
  if (alg === "none") return `${head}.${body}.`;
  const sig = crypto.sign("RSA-SHA256", Buffer.from(`${head}.${body}`), key);
  return `${head}.${body}.${b64u(sig)}`;
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(typeof body === "string" ? body : JSON.stringify(body));
}

http
  .createServer((req, res) => {
    const url = new URL(req.url, issuer);
    const q = url.searchParams;
    if (url.pathname === "/.well-known/openid-configuration") {
      return send(res, 200, {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
        response_types_supported: ["code"],
        id_token_signing_alg_values_supported: ["RS256"],
        code_challenge_methods_supported: ["S256"],
      });
    }
    if (url.pathname === "/jwks") return send(res, 200, { keys: [jwk] });
    if (url.pathname === "/next-user") {
      next = {
        email: q.get("email") || next.email,
        name: q.get("name") || q.get("email") || next.name,
        groups: (q.get("groups") || "").split(",").filter(Boolean),
        tamper: q.get("tamper") || "",
        verified: q.get("verified") !== "false",
      };
      return send(res, 200, next);
    }
    if (url.pathname === "/authorize") {
      if (q.get("client_id") !== CLIENT_ID) return send(res, 400, { error: "unknown client" });
      if (q.get("code_challenge_method") !== "S256") return send(res, 400, { error: "PKCE S256 required" });
      const code = crypto.randomBytes(16).toString("hex");
      codes.set(code, {
        user: next,
        nonce: q.get("nonce"),
        challenge: q.get("code_challenge"),
        redirect: q.get("redirect_uri"),
      });
      const to = new URL(q.get("redirect_uri"));
      to.searchParams.set("code", code);
      to.searchParams.set("state", q.get("state"));
      res.writeHead(302, { location: to.toString() });
      return res.end();
    }
    if (url.pathname === "/token" && req.method === "POST") {
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        const f = new URLSearchParams(raw);
        const c = codes.get(f.get("code"));
        codes.delete(f.get("code"));
        if (!c) return send(res, 400, { error: "invalid_grant", error_description: "unknown or used code" });
        if (f.get("client_id") !== CLIENT_ID || f.get("client_secret") !== CLIENT_SECRET)
          return send(res, 401, { error: "invalid_client" });
        if (f.get("redirect_uri") !== c.redirect) return send(res, 400, { error: "invalid_grant", error_description: "redirect_uri mismatch" });
        const challenge = crypto.createHash("sha256").update(f.get("code_verifier") || "").digest("base64url");
        if (challenge !== c.challenge) return send(res, 400, { error: "invalid_grant", error_description: "PKCE verification failed" });
        const now = Math.floor(Date.now() / 1000);
        const u = c.user;
        const claims = {
          iss: issuer,
          sub: "sub-" + crypto.createHash("sha256").update(u.email).digest("hex").slice(0, 12),
          aud: u.tamper === "aud" ? "someone-else" : CLIENT_ID,
          iat: now,
          exp: u.tamper === "expired" ? now - 3600 : now + 300,
          nonce: u.tamper === "nonce" ? "wrong" : c.nonce,
          email: u.email,
          email_verified: u.verified,
          name: u.name,
          groups: u.groups,
        };
        const opts = u.tamper === "sig" ? { key: other } : u.tamper === "alg" ? { alg: "none" } : {};
        send(res, 200, { access_token: "fake", token_type: "Bearer", expires_in: 300, id_token: sign(claims, opts) });
      });
      return;
    }
    send(res, 404, { error: "not found" });
  })
  .listen(port, "127.0.0.1", () => console.log(`fake OIDC provider on ${issuer}`));
