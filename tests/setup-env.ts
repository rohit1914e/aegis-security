import { siblingDatabaseUrl } from "./db-url";

process.env.DATABASE_URL = siblingDatabaseUrl("TEST_DATABASE_URL", "_test");
