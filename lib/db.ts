import { getMongoClient } from "./mongodb";

export const getDb = async () => {
  const client = await getMongoClient();
  return client.db(process.env.MONGODB_DB ?? "authenticator");
};
