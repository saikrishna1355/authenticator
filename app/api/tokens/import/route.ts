import { NextResponse } from "next/server";
import { ObjectId } from "mongodb";
import { getDb } from "@/lib/db";
import { getSessionUser } from "@/lib/auth";
import { encryptSecret } from "@/lib/crypto";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type ImportToken = {
  label: string;
  issuer: string;
  secret: string;
  digits?: number;
  period?: number;
  algorithm?: string;
  createdAt?: number;
};

type TokenImportDoc = {
  userId: ObjectId;
  label: string;
  issuer: string;
  secretCiphertext: string;
  secretIv: string;
  secretTag: string;
  digits: number;
  period: number;
  algorithm: string;
  createdAt: number;
  updatedAt: number;
};

const normalizeSecret = (value: string) =>
  value.toUpperCase().replace(/[^A-Z2-7]/g, "");

const isValidBase32 = (value: string) => /^[A-Z2-7]+=*$/.test(value);

export async function POST(request: Request) {
  const session = await getSessionUser();
  if (!session) {
    return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
  }

  try {
    const body = await request.json();
    const tokens = Array.isArray(body?.tokens) ? (body.tokens as ImportToken[]) : [];

    if (!tokens.length) {
      return NextResponse.json(
        { ok: false, error: "No tokens provided." },
        { status: 400 }
      );
    }

    const docs = tokens
      .filter((token) => token && token.secret && token.label)
      .map((token): TokenImportDoc | null => {
        const secret = normalizeSecret(String(token.secret));
        if (!secret || !isValidBase32(secret)) return null;
        const algorithm = ["SHA1", "SHA256", "SHA512"].includes(
          String(token.algorithm ?? "").toUpperCase()
        )
          ? String(token.algorithm).toUpperCase()
          : "SHA1";
        const encrypted = encryptSecret(secret);
        return {
          userId: session.userId,
          label: String(token.label ?? "").trim(),
          issuer: String(token.issuer ?? "").trim(),
          secretCiphertext: encrypted.ciphertext,
          secretIv: encrypted.iv,
          secretTag: encrypted.tag,
          digits: token.digits === 8 ? 8 : 6,
          period: token.period === 60 ? 60 : 30,
          algorithm,
          createdAt: token.createdAt ?? Date.now(),
          updatedAt: Date.now(),
        };
      })
      .filter((doc): doc is TokenImportDoc => doc !== null);

    if (!docs.length) {
      return NextResponse.json(
        { ok: false, error: "No valid tokens to import." },
        { status: 400 }
      );
    }

    const db = await getDb();
    await db.collection("tokens").insertMany(docs);

    return NextResponse.json({ ok: true, imported: docs.length });
  } catch (error) {
    return NextResponse.json(
      { ok: false, error: "Unable to import tokens." },
      { status: 500 }
    );
  }
}
