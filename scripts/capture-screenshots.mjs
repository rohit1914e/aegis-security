// README screenshots. Needs a dev server and the demo seed:
//   npm run db:seed    npm run dev    npm run screenshots
import { chromium } from "@playwright/test";

const BASE = process.env.BASE_URL ?? "http://localhost:3150";
const OUT = "docs/screenshots";
const browser = await chromium.launch();
const shot = async (page, name, opts = {}) => {
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(900);
  await page.screenshot({ path: `${OUT}/${name}.png`, ...opts });
  console.log("saved", name);
};
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
const page = await ctx.newPage();
await page.goto(`${BASE}/login`);
await page.getByLabel("Email").fill("nisha@example.com");
await page.getByLabel("Password").fill("aegis-demo-2026");
await page.getByRole("button", { name: "Sign in" }).click();
await page.waitForFunction(() => !location.pathname.startsWith("/login"), null, { timeout: 120_000 });
const W = `${BASE}/w/northwind`;

await page.goto(W);
await shot(page, "overview", { fullPage: true });
await page.goto(`${W}/domains`);
await shot(page, "domains");
await page.getByRole("link", { name: /legacy\.northwind-demo\.com/ }).first().click();
await page.waitForURL(/\/domains\//);
await shot(page, "domain", { fullPage: true });
const scanLink = page.getByRole("link", { name: /scan|Scan/ }).first();
await page.goto(`${W}/alerts`);
await shot(page, "alerts", { fullPage: true });
await page.goto(`${W}/dependencies`);
await page.getByRole("link", { name: /storefront/ }).first().click();
await page.waitForURL(/\/dependencies\//);
await shot(page, "dependencies", { fullPage: true });
await page.goto(`${W}/analytics`);
await shot(page, "analytics", { fullPage: true });
await page.goto(`${W}/members`);
await shot(page, "members");
const m = await browser.newContext({ viewport: { width: 390, height: 800 } });
const mp = await m.newPage();
await mp.goto(BASE);
await shot(mp, "mobile-home");
await browser.close();
