import { Client } from "pg";
import { siblingDatabaseUrl } from "../db-url";

/** Empty tables before every run. (Migrations run in the web server command.) */
export default async function globalSetup() {
  const client = new Client({ connectionString: siblingDatabaseUrl("E2E_DATABASE_URL", "_e2e") });
  await client.connect();
  const { rows } = await client.query(`SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename <> '_prisma_migrations'`);
  if (rows.length) await client.query(`TRUNCATE ${rows.map((r) => `"${r.tablename}"`).join(",")} CASCADE`);
  await client.end();
}
