// The two association files that let the Pill mobile apps open pairing links
// (`/pair/{hub_id}`) directly instead of in a browser:
//
//   GET /.well-known/apple-app-site-association   iOS Universal Links
//   GET /.well-known/assetlinks.json              Android App Links
//
// Both are plain JSON, 200, an hour's public cache, never a redirect (Apple's
// and Google's verifiers follow none). Pure: no Workers-only imports, so
// cf/test runs them in Node.

import { json } from "./http.ts";

export const AASA_PATH = "/.well-known/apple-app-site-association";
export const ASSETLINKS_PATH = "/.well-known/assetlinks.json";

/** The Pill iOS app: team 35599S6N6U, bundle dev.pill.app. */
export const DEFAULT_APPLE_APP_IDS = ["35599S6N6U.dev.pill.app"] as const;
/** The Pill Android app's package name. */
export const ANDROID_PACKAGE = "dev.pill.app";
/** The paths the apps claim: pairing links, and nothing else. */
export const APP_LINK_PATHS = ["/pair/*"] as const;

const CACHE = { "Cache-Control": "public, max-age=3600" };

/** What these routes read from the Worker's environment. All optional. */
export interface WellKnownEnv {
  /** Comma-separated `TEAMID.bundle.id` app ids; unset or blank: {@link DEFAULT_APPLE_APP_IDS}. */
  APPLE_APP_IDS?: string;
  /** Comma-separated SHA-256 signing certificate fingerprints (`AB:CD:…`, 32 bytes); unset: none. */
  ANDROID_APP_LINK_SHA256_FINGERPRINTS?: string;
}

/** A team id (10 upper-case letters or digits), a dot, and a reverse-DNS bundle id. */
const APP_ID = /^[A-Z0-9]{10}\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;

function list(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "");
}

/**
 * The app ids the association names: the configured ones that are well
 * formed (a malformed entry is left out, never served), or the Pill app's
 * when none is configured.
 */
export function appleAppIds(env: WellKnownEnv): string[] {
  const configured = list(env.APPLE_APP_IDS);
  if (configured.length === 0) return [...DEFAULT_APPLE_APP_IDS];
  return [...new Set(configured.filter((id) => APP_ID.test(id)))];
}

/**
 * The configured fingerprints in the colon-separated upper-case form
 * assetlinks.json uses. Bare hex (64 digits) is accepted and given its
 * colons; anything else is left out, so a typo never serves a wrong key.
 */
export function androidFingerprints(env: WellKnownEnv): string[] {
  const out = new Set<string>();
  for (const entry of list(env.ANDROID_APP_LINK_SHA256_FINGERPRINTS)) {
    const upper = entry.toUpperCase();
    if (!/^[0-9A-F]{2}(:[0-9A-F]{2}){31}$/.test(upper) && !/^[0-9A-F]{64}$/.test(upper)) continue;
    out.add(upper.replace(/:/g, "").match(/../g)!.join(":"));
  }
  return [...out];
}

/** The apple-app-site-association document: iOS 13+ `components` and the older `paths`, per app id. */
export function appleAppSiteAssociation(env: WellKnownEnv): unknown {
  return {
    applinks: {
      apps: [],
      details: appleAppIds(env).map((id) => ({
        appIDs: [id],
        components: APP_LINK_PATHS.map((path) => ({ "/": path })),
        appID: id,
        paths: [...APP_LINK_PATHS],
      })),
    },
  };
}

/** The Digital Asset Links statement list: empty until a fingerprint is configured. */
export function assetLinks(env: WellKnownEnv): unknown[] {
  const fingerprints = androidFingerprints(env);
  if (fingerprints.length === 0) return [];
  return [
    {
      relation: ["delegate_permission/common.handle_all_urls"],
      target: { namespace: "android_app", package_name: ANDROID_PACKAGE, sha256_cert_fingerprints: fingerprints },
    },
  ];
}

/** The answer for a well-known path, or null when the path is not one of these. GET and HEAD only (the router checks). */
export function wellKnown(path: string, env: WellKnownEnv): Response | null {
  if (path === AASA_PATH) return json(appleAppSiteAssociation(env), 200, CACHE);
  if (path === ASSETLINKS_PATH) return json(assetLinks(env), 200, CACHE);
  return null;
}
