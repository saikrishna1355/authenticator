import { NextResponse } from "next/server";
import { getDb } from "@/lib/db";
import { generateToken } from "@/lib/auth";
import { normalizeEmail, isValidEmail } from "@/lib/validators";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const email = normalizeEmail(String(body.email ?? ""));

    if (!isValidEmail(email)) {
      return NextResponse.json({ ok: false, error: "Invalid email." }, { status: 400 });
    }

    const db = await getDb();
    const user = await db.collection("users").findOne({ email });
    if (!user) {
      return NextResponse.json({ ok: true });
    }

    if (user.verified) {
      return NextResponse.json({ ok: true, alreadyVerified: true });
    }

    const verificationToken = generateToken(36);
    const verificationTokenExpires = new Date(Date.now() + 24 * 60 * 60 * 1000);

    await db.collection("users").updateOne(
      { _id: user._id },
      { $set: { verificationToken, verificationTokenExpires, updatedAt: new Date() } }
    );

    return NextResponse.json({ ok: true, verificationToken });
  } catch (error) {
    return NextResponse.json(
      { ok: false, error: "Unable to generate verification token." },
      { status: 500 }
    );
  }
}
