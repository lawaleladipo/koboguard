#!/usr/bin/env node
/**
 * Weekly "Report mistake" triage (docs/LAUNCH_PLAN.md item 31).
 * Lists untriaged 👎 feedback from the last N days (default 7) as a Markdown table, so real misses
 * can become eval cases in lib/evalSuite.ts. Read-only.
 *
 *   npm run feedback:triage            # last 7 days
 *   npm run feedback:triage -- 30      # last 30 days
 *
 * Needs SUPABASE_URL (or NEXT_PUBLIC_SUPABASE_URL) and SUPABASE_SERVICE_ROLE_KEY (read from
 * .env.local by the npm script). Mark rows handled by setting triage_status in Supabase.
 */
const days = Number(process.argv[2] ?? "7") || 7;
const url = (process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL || "").replace(/\/+$/, "");
const key = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
if (!url || !key) {
  process.stderr.write("feedback-triage: set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY\n");
  process.exit(1);
}

const since = new Date(Date.now() - days * 86_400_000).toISOString();
const q = new URLSearchParams({
  select: "created_at,case_id,verdict,comment,triage_status",
  rating: "eq.down",
  triage_status: "eq.new",
  created_at: `gte.${since}`,
  order: "created_at.desc",
  limit: "200",
});
const res = await fetch(`${url}/rest/v1/verdict_feedback?${q}`, {
  headers: { apikey: key, Authorization: `Bearer ${key}` },
});
if (!res.ok) {
  process.stderr.write(`feedback-triage: Supabase returned ${res.status}\n`);
  process.exit(1);
}
const rows = await res.json();

const byVerdict = rows.reduce((acc, r) => ((acc[r.verdict ?? "?"] = (acc[r.verdict ?? "?"] ?? 0) + 1), acc), {});
const cell = (v) => String(v ?? "").replace(/\|/g, "\\|").replace(/\s+/g, " ").slice(0, 160);

const out = [
  `# Report-mistake triage — last ${days} day(s): ${rows.length} untriaged`,
  "",
  `By verdict: ${Object.entries(byVerdict).map(([v, n]) => `${v} ${n}`).join(", ") || "none"}`,
  "",
  "Look first at NO_RED_FLAGS / CHECK_INCOMPLETE reports on real scams (missed scams), then",
  "SCAM_DETECTED reports on genuine messages (false alarms).",
  "",
  "| When (UTC) | Case | Verdict | Note |",
  "|---|---|---|---|",
  ...rows.map((r) => `| ${cell(r.created_at).slice(0, 16)} | ${cell(r.case_id)} | ${cell(r.verdict)} | ${cell(r.comment)} |`),
];
process.stdout.write(`${out.join("\n")}\n`);
