import { NextResponse } from "next/server";
import { ObjectId } from "mongodb";
import { getDb } from "@/lib/db";
import { getSessionUser } from "@/lib/auth";
import { encryptSecret, decryptSecret } from "@/lib/crypto";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type TokenPayload = {
  label: string;
  issuer: string;
  secret: string;
  digits: number;
  period: number;
  algorithm: string;
};

const normalizeSecret = (value: string) =>
  value.toUpperCase().replace(/[^A-Z2-7]/g, "");

const isValidBase32 = (value: string) => /^[A-Z2-7]+=*$/.test(value);

const sanitizeToken = (token: any) => ({
  id: token._id.toString(),
  label: token.label ?? "",
  issuer: token.issuer ?? "",
  secret: token.secret,
  digits: token.digits ?? 6,
  period: token.period ?? 30,
  algorithm: token.algorithm ?? "SHA1",
  createdAt: token.createdAt ? Number(token.createdAt) : Date.now(),
});

export async function GET() {
  const session = await getSessionUser();
  if (!session) {
    return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
  }

  const db = await getDb();
  const tokens = await db
    .collection("tokens")
    .find({ userId: session.userId })
    .sort({ createdAt: -1 })
    .toArray();

  const hydrated = tokens.map((token) => {
    const secret = decryptSecret({
      ciphertext: token.secretCiphertext,
      iv: token.secretIv,
      tag: token.secretTag,
    });
    return sanitizeToken({ ...token, secret });
  });

  return NextResponse.json({ ok: true, tokens: hydrated });
}

export async function POST(request: Request) {
  const session = await getSessionUser();
  if (!session) {
    return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
  }

  try {
    const body = (await request.json()) as TokenPayload;
    const secret = normalizeSecret(String(body.secret ?? ""));
    const label = String(body.label ?? "").trim();
    const issuer = String(body.issuer ?? "").trim();

    if (!secret || !label) {
      return NextResponse.json(
        { ok: false, error: "Secret and label are required." },
        { status: 400 }
      );
    }

    if (!isValidBase32(secret)) {
      return NextResponse.json(
        { ok: false, error: "Secret must be valid Base32 (A-Z, 2-7)." },
        { status: 400 }
      );
    }

    const algorithm = ["SHA1", "SHA256", "SHA512"].includes(
      String(body.algorithm ?? "").toUpperCase()
    )
      ? String(body.algorithm).toUpperCase()
      : "SHA1";
    const encrypted = encryptSecret(secret);
    const db = await getDb();
    const result = await db.collection("tokens").insertOne({
      userId: session.userId,
      label,
      issuer,
      secretCiphertext: encrypted.ciphertext,
      secretIv: encrypted.iv,
      secretTag: encrypted.tag,
      digits: body.digits === 8 ? 8 : 6,
      period: body.period === 60 ? 60 : 30,
      algorithm,
      createdAt: Date.now(),
      updatedAt: Date.now(),
    });

    const token = {
      _id: result.insertedId as ObjectId,
      label,
      issuer,
      secret,
      digits: body.digits === 8 ? 8 : 6,
      period: body.period === 60 ? 60 : 30,
      algorithm,
      createdAt: Date.now(),
    };

    return NextResponse.json({ ok: true, token: sanitizeToken(token) });
  } catch (error) {
    return NextResponse.json(
      { ok: false, error: "Unable to save token." },
      { status: 500 }
    );
  }
}

export async function DELETE() {
  const session = await getSessionUser();
  if (!session) {
    return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
  }

  const db = await getDb();
  await db.collection("tokens").deleteMany({ userId: session.userId });
  return NextResponse.json({ ok: true });
}
