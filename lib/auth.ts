import bcrypt from "bcryptjs";
import { nanoid } from "nanoid";
import { cookies } from "next/headers";
import { ObjectId } from "mongodb";
import { getDb } from "./db";

export const SESSION_COOKIE = "auth_session";
const SESSION_TTL_DAYS = 14;

export const hashPassword = async (password: string) => bcrypt.hash(password, 12);

export const verifyPassword = async (password: string, hash: string) =>
  bcrypt.compare(password, hash);

export const generateToken = (size = 32) => nanoid(size);

export const createSession = async (userId: ObjectId) => {
  const db = await getDb();
  const token = generateToken(48);
  const expiresAt = new Date(Date.now() + SESSION_TTL_DAYS * 24 * 60 * 60 * 1000);
  await db.collection("sessions").insertOne({
    token,
    userId,
    createdAt: new Date(),
    expiresAt,
    lastUsedAt: new Date(),
  });
  return { token, expiresAt };
};

export const getSessionUser = async () => {
  const cookieStore = await cookies();
  const sessionToken = cookieStore.get(SESSION_COOKIE)?.value;
  if (!sessionToken) return null;

  const db = await getDb();
  const session = await db.collection("sessions").findOne({
    token: sessionToken,
    expiresAt: { $gt: new Date() },
  });

  if (!session) return null;

  const user = await db.collection("users").findOne({
    _id: session.userId,
  });

  if (!user) return null;

  await db.collection("sessions").updateOne(
    { _id: session._id },
    { $set: { lastUsedAt: new Date() } }
  );

  return {
    user: {
      id: user._id.toString(),
      email: user.email,
      verified: Boolean(user.verified),
    },
    userId: user._id as ObjectId,
    sessionToken,
  };
};
