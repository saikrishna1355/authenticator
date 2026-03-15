import { NextResponse } from "next/server";
import { getDb } from "@/lib/db";
import { hashPassword } from "@/lib/auth";
import { isValidPassword, isStrongPassword } from "@/lib/validators";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const token = String(body.token ?? "").trim();
    const password = String(body.password ?? "");

    if (!token) {
      return NextResponse.json({ ok: false, error: "Missing token." }, { status: 400 });
    }

    if (!isValidPassword(password)) {
      return NextResponse.json(
        { ok: false, error: "Password must be at least 8 characters." },
        { status: 400 }
      );
    }

    if (!isStrongPassword(password)) {
      return NextResponse.json(
        { ok: false, error: "Password must include upper, lower, and a number." },
        { status: 400 }
      );
    }

    const db = await getDb();
    const user = await db.collection("users").findOne({
      resetToken: token,
      resetTokenExpires: { $gt: new Date() },
    });

    if (!user) {
      return NextResponse.json(
        { ok: false, error: "Invalid or expired reset token." },
        { status: 400 }
      );
    }

    const passwordHash = await hashPassword(password);

    await db.collection("users").updateOne(
      { _id: user._id },
      {
        $set: {
          passwordHash,
          verified: true,
          updatedAt: new Date(),
        },
        $unset: { resetToken: "", resetTokenExpires: "" },
      }
    );

    await db.collection("sessions").deleteMany({ userId: user._id });

    return NextResponse.json({ ok: true });
  } catch (error) {
    return NextResponse.json(
      { ok: false, error: "Unable to reset password." },
      { status: 500 }
    );
  }
}
