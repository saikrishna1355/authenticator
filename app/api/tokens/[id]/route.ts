import { NextResponse } from "next/server";
import { ObjectId } from "mongodb";
import { getDb } from "@/lib/db";
import { getSessionUser } from "@/lib/auth";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function DELETE(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const session = await getSessionUser();
  if (!session) {
    return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await context.params;
  if (!id) {
    return NextResponse.json({ ok: false, error: "Missing token id." }, { status: 400 });
  }
  if (!ObjectId.isValid(id)) {
    return NextResponse.json({ ok: false, error: "Invalid token id." }, { status: 400 });
  }

  const db = await getDb();
  await db.collection("tokens").deleteOne({
    _id: new ObjectId(id),
    userId: session.userId,
  });

  return NextResponse.json({ ok: true });
}
