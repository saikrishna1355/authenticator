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

    const resetToken = generateToken(40);
    const resetTokenExpires = new Date(Date.now() + 60 * 60 * 1000);

    await db.collection("users").updateOne(
      { _id: user._id },
      {
        $set: { resetToken, resetTokenExpires, updatedAt: new Date() },
      }
    );

    return NextResponse.json({ ok: true, resetToken });
  } catch (error) {
    return NextResponse.json(
      { ok: false, error: "Unable to start reset." },
      { status: 500 }
    );
  }
}
