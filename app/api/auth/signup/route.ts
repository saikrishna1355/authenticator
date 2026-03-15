import { NextResponse } from "next/server";
import { ObjectId } from "mongodb";
import { getDb } from "@/lib/db";
import { hashPassword, generateToken } from "@/lib/auth";
import { normalizeEmail, isValidEmail, isValidPassword, isStrongPassword } from "@/lib/validators";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  try {
    const body = await request.json();
    const email = normalizeEmail(String(body.email ?? ""));
    const password = String(body.password ?? "");

    if (!isValidEmail(email)) {
      return NextResponse.json({ ok: false, error: "Invalid email address." }, { status: 400 });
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
    const existing = await db.collection("users").findOne({ email });
    if (existing) {
      return NextResponse.json(
        { ok: false, error: "Email already in use." },
        { status: 409 }
      );
    }

    const passwordHash = await hashPassword(password);
    const verificationToken = generateToken(36);
    const verificationTokenExpires = new Date(Date.now() + 24 * 60 * 60 * 1000);

    const result = await db.collection("users").insertOne({
      email,
      passwordHash,
      verified: false,
      verificationToken,
      verificationTokenExpires,
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    const userId = result.insertedId as ObjectId;

    const response = NextResponse.json({
      ok: true,
      verificationToken,
      user: { id: userId.toString(), email, verified: false },
    });
    return response;
  } catch (error) {
    console.error("Signup error:", error);
    const message =
      process.env.NODE_ENV === "production"
        ? "Unable to create account."
        : error instanceof Error
          ? error.message
          : "Unknown error.";
    return NextResponse.json(
      { ok: false, error: message },
      { status: 500 }
    );
  }
}
