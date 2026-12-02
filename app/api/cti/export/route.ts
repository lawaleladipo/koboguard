import { NextRequest, NextResponse } from "next/server";
import { verifyCtiRequestAuth } from "@/lib/ctiAuth";
import {
  buildCsvBlocklist,
  buildSecOpsYaraLDraft,
  buildStix21Bundle,
  getCtiSnapshot,
} from "@/lib/ctiStore";

export async function GET(req: NextRequest) {
  const identity = await verifyCtiRequestAuth(req);
  if (!identity.authorized) {
    return NextResponse.json({ error: "Unauthorized CTI analyst endpoint." }, { status: 401 });
  }

  const fmt = (req.nextUrl.searchParams.get("format") ?? "stix").toLowerCase();
  // By default, export ONLY analyst-verified or OpenPhish-verified indicators (never unverified user submissions)
  const includeQuarantined = req.nextUrl.searchParams.get("includeQuarantined") === "1";

  if (fmt === "stix") {
    return new NextResponse(
      JSON.stringify(buildStix21Bundle({ includeQuarantined }), null, 2),
      {
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Disposition": 'attachment; filename="koboguard_stix21_bundle.json"',
        },
      }
    );
  }

  if (fmt === "yaral") {
    return new NextResponse(buildSecOpsYaraLDraft({ includeQuarantined }), {
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Disposition":
          'attachment; filename="koboguard_nigerian_fintech_phishing_domains.yaral"',
      },
    });
  }

  if (fmt === "csv") {
    return new NextResponse(buildCsvBlocklist({ includeQuarantined }), {
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": 'attachment; filename="koboguard_iocs_blocklist.csv"',
      },
    });
  }

  return NextResponse.json(getCtiSnapshot());
}
