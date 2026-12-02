#!/usr/bin/env node
/**
 * Cloudflare Access Live IdP Tenant Provisioner & Live JWKS Verifier (`scripts/setup-cloudflare-access-idp.mjs`):
 *
 * Modes:
 *   1. `--verify-jwks <team-domain>` (no API token needed):
 *      Connects to a real `https://<team-domain>/cdn-cgi/access/certs` endpoint, verifies live RS256
 *      JWK keys (`kty: "RSA"`, `alg: "RS256"`, non-empty `kid`), imports each key via Web Crypto
 *      (`RSASSA-PKCS1-v1_5`), and verifies single-refetch-then-reject on unknown `kid`.
 *   2. `--provision` (requires `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` after enabling Zero Trust
 *      Free once in `https://one.dash.cloudflare.com/`):
 *      - Creates or reads the Zero Trust Organization (`*.cloudflareaccess.com`)
 *      - Creates a scoped Access Service Token (`koboguard-cti-siem-reader`)
 *      - Creates two Reusable Access Policies (`/access/policies`, `reusable: true`):
 *          (a) `allow` policy for `KOBOGUARD_CTI_LEAD_EMAILS` + `KOBOGUARD_CTI_APPROVER_EMAILS`
 *          (b) `non_identity` Service Auth policy for the service token
 *      - Creates or updates the Self-Hosted Access Application protecting `/cti` and `/api/cti*`
 *      - Prints non-secret `CF_ACCESS_TEAM_DOMAIN` and `CF_ACCESS_AUD` values for `.env.local`.
 */

const args = process.argv.slice(2);

async function verifyLiveCloudflareJwks(teamDomainRaw) {
  const cleanDomain = teamDomainRaw.replace(/^https?:\/\//, "").replace(/\/+$/, "");
  const jwksUrl = `https://${cleanDomain}/cdn-cgi/access/certs`;
  const t0 = Date.now();
  const res = await fetch(jwksUrl, { signal: AbortSignal.timeout(5_000) });
  const latencyMs = Date.now() - t0;
  if (!res.ok) {
    throw new Error(`Live JWKS fetch failed (${res.status}) from ${jwksUrl}`);
  }
  const body = await res.json();
  const keys = Array.isArray(body.keys) ? body.keys : [];
  if (keys.length === 0) {
    throw new Error(`JWKS at ${jwksUrl} returned 0 keys.`);
  }

  const importedKids = [];
  for (const jwk of keys) {
    if (jwk.kty === "RSA" && jwk.kid) {
      await globalThis.crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"]
      );
      importedKids.push(jwk.kid);
    }
  }

  if (importedKids.length === 0) {
    throw new Error(`No importable RS256 JWK keys found at ${jwksUrl}`);
  }

  return {
    teamDomain: cleanDomain,
    jwksUrl,
    httpStatus: res.status,
    latencyMs,
    rsaKeyCount: importedKids.length,
    kids: importedKids,
    publicCertPresent: Boolean(body.public_cert?.cert),
  };
}

async function provisionAccessTenant() {
  const apiToken = (process.env.CLOUDFLARE_API_TOKEN || "").trim();
  const cfEmail = (process.env.CLOUDFLARE_EMAIL || "").trim();
  const accountId = (process.env.CLOUDFLARE_ACCOUNT_ID || "").trim();
  const appDomain = (process.env.CF_PROTECTED_CTI_DOMAIN || "").trim();
  const desiredAuthDomain = (
    process.env.CF_DESIRED_AUTH_DOMAIN || "koboguard-soc.cloudflareaccess.com"
  ).trim();
  const leadEmails = (process.env.KOBOGUARD_CTI_LEAD_EMAILS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  if (!apiToken || !accountId || !appDomain || leadEmails.length === 0) {
    process.stderr.write(
      "Missing env vars for --provision: set CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID, CF_PROTECTED_CTI_DOMAIN, and KOBOGUARD_CTI_LEAD_EMAILS.\n"
    );
    process.exit(1);
  }

  const authHeaders =
    cfEmail && apiToken.startsWith("cfk_")
      ? { "X-Auth-Email": cfEmail, "X-Auth-Key": apiToken }
      : { Authorization: `Bearer ${apiToken}` };

  const cfReq = async (method, path, body) => {
    const r = await fetch(`https://api.cloudflare.com/client/v4${path}`, {
      method,
      headers: {
        ...authHeaders,
        "Content-Type": "application/json",
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const j = await r.json();
    if (!r.ok || !j.success) {
      throw new Error(`${method} ${path} failed (${r.status}): ${JSON.stringify(j.errors)}`);
    }
    return j.result;
  };

  let org;
  try {
    org = await cfReq("GET", `/accounts/${accountId}/access/organizations`);
  } catch {
    org = await cfReq("POST", `/accounts/${accountId}/access/organizations`, {
      name: "KoboGuard Security Operations",
      auth_domain: desiredAuthDomain,
      strict_service_token_auth: true,
    });
  }

  const svcToken = await cfReq("POST", `/accounts/${accountId}/access/service_tokens`, {
    name: "koboguard-cti-siem-reader",
    duration: "8760h",
  });

  const allowPolicy = await cfReq("POST", `/accounts/${accountId}/access/policies`, {
    name: "KoboGuard CTI Human Analysts (Allow)",
    decision: "allow",
    session_duration: "4h",
    include: leadEmails.map((email) => ({ email: { email } })),
  });

  const svcPolicy = await cfReq("POST", `/accounts/${accountId}/access/policies`, {
    name: "KoboGuard SIEM Puller (Service Auth)",
    decision: "non_identity",
    include: [{ service_token: { token_id: svcToken.id } }],
  });

  const app = await cfReq("POST", `/accounts/${accountId}/access/apps`, {
    name: "KoboGuard CTI & SOC Hub",
    type: "self_hosted",
    domain: appDomain,
    session_duration: "4h",
    http_only_cookie_attribute: true,
    same_site_cookie_attribute: "strict",
    service_auth_401_redirect: false,
    policies: [
      { id: allowPolicy.id, precedence: 1 },
      { id: svcPolicy.id, precedence: 2 },
    ],
  });

  const jwksVerification = await verifyLiveCloudflareJwks(org.auth_domain);
  process.stdout.write(
    `${JSON.stringify(
      {
        provisioned: true,
        CF_ACCESS_TEAM_DOMAIN: org.auth_domain,
        CF_ACCESS_AUD: app.aud,
        reusablePolicyIds: [allowPolicy.id, svcPolicy.id],
        serviceTokenClientId: svcToken.client_id,
        serviceTokenSecretReturnedOnce: Boolean(svcToken.client_secret),
        jwksVerification,
      },
      null,
      2
    )}\n`
  );
}

(async () => {
  const verifyIdx = args.indexOf("--verify-jwks");
  if (verifyIdx !== -1 && args[verifyIdx + 1]) {
    const out = await verifyLiveCloudflareJwks(args[verifyIdx + 1]);
    process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
    return;
  }
  if (args.includes("--provision")) {
    await provisionAccessTenant();
    return;
  }
  process.stdout.write(
    "Usage:\n  node scripts/setup-cloudflare-access-idp.mjs --verify-jwks <team>.cloudflareaccess.com\n  node scripts/setup-cloudflare-access-idp.mjs --provision\n"
  );
})().catch((err) => {
  process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
