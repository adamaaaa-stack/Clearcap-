import { NextResponse } from "next/server";
import fs from "node:fs/promises";
import path from "node:path";

export const runtime = "nodejs";

interface WaitlistSubmission {
  contact: string;
  role: string;
  building: string;
  currentPain?: string;
  interestedInCofounding?: boolean;
  submittedAt: string;
}

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as Partial<WaitlistSubmission>;
    const contact = (body.contact ?? "").trim();
    const role = (body.role ?? "AI Developer").trim();
    const building = (body.building ?? "").trim();
    const currentPain = (body.currentPain ?? "").trim();
    const interestedInCofounding = Boolean(body.interestedInCofounding);

    if (!contact || contact.length < 3 || contact.length > 160) {
      return NextResponse.json(
        { error: "Please enter a valid email address or X / GitHub handle." },
        { status: 400 }
      );
    }

    if (!building || building.length < 4 || building.length > 600) {
      return NextResponse.json(
        { error: "Tell us briefly what your agent or project is doing (at least 4 characters)." },
        { status: 400 }
      );
    }

    const entry: WaitlistSubmission = {
      contact,
      role,
      building,
      currentPain,
      interestedInCofounding,
      submittedAt: new Date().toISOString(),
    };

    // 1. Optional instant webhook alert (Discord / Slack / Zapier / Formspree via .env)
    const webhookUrl = process.env.CLEARCAP_WAITLIST_WEBHOOK_URL;
    if (webhookUrl) {
      try {
        await fetch(webhookUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            content: `New Clearcap Early Access Signup\n• Contact: ${entry.contact}\n• Role: ${entry.role}\n• Building: ${entry.building}\n• Pain: ${entry.currentPain || "n/a"}\n• Co-Founder Interest: ${entry.interestedInCofounding ? "YES" : "No"}`,
            ...entry,
          }),
        });
      } catch {
        // Non-fatal: still persist locally below
      }
    }

    // 2. Local JSONL persistence fallback (zero-cost development capture)
    try {
      const dataDir = path.join(process.cwd(), ".data");
      await fs.mkdir(dataDir, { recursive: true });
      await fs.appendFile(
        path.join(dataDir, "waitlist.jsonl"),
        `${JSON.stringify(entry)}\n`,
        "utf-8"
      );
    } catch {
      // Read-only serverless environments (e.g. Vercel without webhook) gracefully succeed
    }

    return NextResponse.json({
      ok: true,
      message: "You're on the early-access list. We'll reach out directly when Base Sepolia ↔ Solana Devnet opens.",
    });
  } catch {
    return NextResponse.json({ error: "Could not process submission." }, { status: 500 });
  }
}
