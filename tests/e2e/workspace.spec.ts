import { expect, test, type Browser, type Page } from "@playwright/test";

test.describe.configure({ mode: "serial" });

const id = Math.random().toString(36).slice(2, 8);
const PASSWORD = "correct-horse-1";
const slug = `acme-${id}`;
let inviteLink = "";

async function register(page: Page, name: string, email: string, next = "/onboarding") {
  await page.goto("/register");
  await page.getByLabel("Your name").fill(name);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(new RegExp(next));
}
async function user(browser: Browser, name: string, email: string) {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await register(page, name, email);
  return { ctx, page };
}

test("an owner creates a workspace and adds a domain, which stays unscannable until ownership is proven", async ({ browser }) => {
  const o = await user(browser, "Olga Owner", `olga-${id}@example.com`);
  await o.page.getByLabel("Workspace name").fill(`Acme ${id}`);
  await o.page.getByLabel("Workspace address").fill(slug);
  await o.page.getByRole("button", { name: "Create workspace" }).click();
  await expect(o.page).toHaveURL(new RegExp(`/w/${slug}$`));

  await o.page.goto(`/w/${slug}/domains`);
  await o.page.getByLabel("Domain", { exact: true }).fill(`shop-${id}.example.com`);
  await o.page.getByRole("button", { name: "Add domain" }).click();
  await expect(o.page).toHaveURL(/\/domains\/[a-z0-9]+$/);
  await expect(o.page.getByText("aegis-site-verification=").first()).toBeVisible();
  await expect(o.page.getByText("Prove you control this domain before Aegis will scan it.").first()).toBeVisible();
  // Private and internal targets are refused outright.
  await o.page.goto(`/w/${slug}/domains`);
  await o.page.getByLabel("Domain", { exact: true }).fill("localhost");
  await o.page.getByRole("button", { name: "Add domain" }).click();
  await expect(o.page.getByRole("alert").first()).toBeVisible();

  // Invite someone as a viewer and keep the link.
  await o.page.goto(`/w/${slug}/members`);
  await o.page.getByLabel("Email").fill(`vera-${id}@example.com`);
  await o.page.getByLabel("Role").first().selectOption("VIEWER");
  await o.page.getByRole("button", { name: "Send invitation" }).click();
  const code = o.page.locator("code").filter({ hasText: "/invite/" });
  await expect(code).toBeVisible();
  inviteLink = new URL((await code.innerText()).trim()).pathname;
  await o.ctx.close();
});

test("an invited viewer can read but not change anything, and outsiders cannot see the workspace", async ({ browser }) => {
  // The wrong account can't accept someone else's invitation.
  const wrong = await user(browser, "Wes Wrong", `wes-${id}@example.com`);
  await wrong.page.goto(inviteLink);
  await expect(wrong.page.getByText("Wrong account")).toBeVisible();
  expect((await wrong.page.goto(`/w/${slug}`))?.status()).toBe(404);
  await wrong.ctx.close();

  const v = await user(browser, "Vera Viewer", `vera-${id}@example.com`);
  await v.page.goto(inviteLink);
  await v.page.getByRole("button", { name: "Accept invitation" }).click();
  await expect(v.page).toHaveURL(new RegExp(`/w/${slug}$`));
  await v.page.goto(`/w/${slug}/domains`);
  await expect(v.page.getByText(`shop-${id}.example.com`)).toBeVisible();
  await expect(v.page.getByText("Add a domain")).toHaveCount(0);
  await v.page.goto(`/w/${slug}/members`);
  await expect(v.page.getByRole("button", { name: "Send invitation" })).toHaveCount(0);
  // The link works once.
  const again = await v.ctx.newPage();
  await again.goto(inviteLink);
  await expect(again.getByText(/not valid|Wrong account/)).toBeVisible();
  await v.ctx.close();
});

test("anonymous users are sent to sign in, the cron endpoint needs its secret, and security headers are set", async ({ browser, request }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(`/w/${slug}`);
  await expect(page).toHaveURL(/\/login/);
  await ctx.close();
  expect((await request.post("/api/cron/tick")).status()).toBe(404);
  expect((await request.post("/api/cron/tick", { headers: { authorization: "Bearer wrong" } })).status()).toBe(404);
  const ok = await request.post("/api/cron/tick", { headers: { authorization: "Bearer e2e-cron-secret-0123456789abcdef0123" } });
  expect(ok.status()).toBe(200);
  const h = (await request.get("/")).headers();
  expect(h["x-content-type-options"]).toBe("nosniff");
  expect(h["content-security-policy"]).toContain("default-src");
});

test("pages don't scroll sideways on a phone", async ({ browser }) => {
  const ctx = await browser.newContext({ viewport: { width: 375, height: 740 } });
  const page = await ctx.newPage();
  for (const path of ["/", "/login", "/register"]) {
    await page.goto(path);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), path).toBeLessThanOrEqual(0);
  }
  await ctx.close();
});
