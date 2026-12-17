/**
 * Version of the privacy notice (app/privacy/page.tsx) a person agrees to before Cloud AI checks.
 * Bump whenever the notice changes in substance: the server then only accepts consent given to the
 * new version, and the page asks everyone again. Client-safe (no Node imports), shared by the
 * page and lib/consent.ts.
 */
export const PRIVACY_NOTICE_VERSION = "2026-12-17-v2";
