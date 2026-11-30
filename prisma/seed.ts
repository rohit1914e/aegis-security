/**
 * Demo data. Scans are REAL: the scanner runs its actual checks (TLS, headers, cookies, DNS) against
 * small local servers started here, one hardened and one deliberately weak, so the dashboard has honest
 * findings, a score history and a diff. The two demo domains are marked verified directly (the ownership
 * check itself is covered by tests). The dependency check queries the real OSV.dev API with a small
 * lockfile of old, known-vulnerable package versions, so it needs internet access.
 *   npm run db:seed
 */
import "dotenv/config";
import type { IncomingMessage, ServerResponse } from "node:http";
import bcrypt from "bcryptjs";
import { db } from "../src/lib/db";
import { runDependencyScan } from "../src/lib/deps/service";
import { executeScan, startScan } from "../src/lib/scan/run";
import { newVerificationToken } from "../src/lib/verify";
import { makeCa, makeLeaf } from "../tests/helpers/certs";
import { startHttp, startHttps, testContext } from "../tests/helpers/servers";
import type { DnsLookups } from "../src/lib/checks/dns";

const PASSWORD = process.env.DEMO_PASSWORD ?? "aegis-demo-2026";
const OWNER = "nisha@example.com";
const VIEWER = "dev@example.com";
const GOOD = "app.northwind-demo.com";
const WEAK = "legacy.northwind-demo.com";

const HARDENED = {
  "strict-transport-security": "max-age=63072000; includeSubDomains",
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=()",
};
let weakFixed = false;

function site(req: IncomingMessage, res: ServerResponse) {
  const host = (req.headers.host ?? "").split(":")[0];
  if (host === GOOD || (host === WEAK && weakFixed)) {
    for (const [k, v] of Object.entries(HARDENED)) res.setHeader(k, v);
    res.setHeader("set-cookie", "sid=demo; Secure; HttpOnly; SameSite=Lax; Path=/");
  } else {
    res.setHeader("x-powered-by", "Express");
    res.setHeader("server", "Apache/2.4.29 (Ubuntu)");
    res.setHeader("set-cookie", "session=demo-value; Path=/");
  }
  res.end("<html>demo</html>");
}

const nodata = () => Promise.reject(Object.assign(new Error(), { code: "ENODATA" }));
const dns: DnsLookups = {
  resolveTxt: async (n) => (n === GOOD ? [["v=spf1 -all"]] : n === `_dmarc.${GOOD}` ? [["v=DMARC1; p=reject"]] : nodata()),
  resolveCaa: async () => nodata(),
  resolveMx: async () => [],
  query: async () => ({ id: 1, rcode: 0, authenticated: false, truncated: false, answers: [] }),
};

const LOCKFILE = JSON.stringify({
  name: "storefront",
  lockfileVersion: 3,
  packages: {
    "": { name: "storefront" },
    "node_modules/lodash": { version: "4.17.15" },
    "node_modules/minimist": { version: "1.2.5" },
    "node_modules/express": { version: "4.17.1" },
    "node_modules/axios": { version: "0.21.0" },
    "node_modules/left-pad": { version: "1.3.0" },
  },
});

async function main() {
  await db.user.deleteMany({ where: { email: { in: [OWNER, VIEWER] } } });
  await db.workspace.deleteMany({ where: { slug: "northwind" } });
  const passwordHash = await bcrypt.hash(PASSWORD, 12);
  const owner = await db.user.create({ data: { email: OWNER, name: "Nisha Rao", passwordHash } });
  const viewer = await db.user.create({ data: { email: VIEWER, name: "Dev Kapoor", passwordHash } });
  const ws = await db.workspace.create({
    data: { name: "Northwind", slug: "northwind", memberships: { create: [{ userId: owner.id, role: "OWNER" }, { userId: viewer.id, role: "VIEWER" }] } },
  });
  const mk = (hostname: string) =>
    db.domain.create({ data: { workspaceId: ws.id, hostname, verificationToken: newVerificationToken(), status: "VERIFIED", verifiedAt: new Date(), lastCheckedAt: new Date(), scanIntervalHours: 24 } });
  const [good, weak] = [await mk(GOOD), await mk(WEAK)];

  const ca = makeCa();
  const https = await startHttps(makeLeaf({ names: [GOOD, WEAK], ca, days: 40 }), site);
  const http = await startHttp((req, res) => {
    res.writeHead(301, { location: `https://${(req.headers.host ?? GOOD).split(":")[0]}/` });
    res.end();
  });
  const net = testContext({ hosts: { [GOOD]: ["127.0.0.1"], [WEAK]: ["127.0.0.1"] }, allow: ["127.0.0.1"], ports: { 80: http.port, 443: https.port }, ca: [ca.cert] });

  const run = async (domainId: string) => executeScan(await startScan({ workspaceId: ws.id, domainId, trigger: "MANUAL", requestedBy: owner.id }), { net, dns });
  for (const d of [good, weak]) await run(d.id);
  // The weak site is fixed after its first scan, so the next scan shows a real improvement and a diff.
  weakFixed = true;
  await run(weak.id);
  weakFixed = false;
  await run(weak.id);
  await run(good.id);

  await runDependencyScan({ workspaceId: ws.id, project: "storefront", filename: "package-lock.json", content: LOCKFILE, uploadedBy: owner.id });
  await https.close();
  await http.close();
  console.log(`Seeded workspace "Northwind". Sign in as ${OWNER} (owner) or ${VIEWER} (viewer) with password ${PASSWORD}`);
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(() => db.$disconnect());
