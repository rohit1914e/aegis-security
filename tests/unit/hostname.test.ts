import { describe, expect, it } from "vitest";
import { ancestorNames, normalizeHostname } from "@/lib/net/hostname";

const ok = (input: string) => {
  const r = normalizeHostname(input);
  if (!r.ok) throw new Error(`expected ok for ${input}: ${r.error}`);
  return r.hostname;
};
const err = (input: string) => {
  const r = normalizeHostname(input);
  if (r.ok) throw new Error(`expected an error for ${input}, got ${r.hostname}`);
  return r.error;
};

describe("normalizeHostname", () => {
  it("canonicalises case, scheme, path and trailing dot", () => {
    expect(ok("Shop.Example.COM")).toBe("shop.example.com");
    expect(ok("https://shop.example.com/some/path?q=1")).toBe("shop.example.com");
    expect(ok("example.com.")).toBe("example.com");
    expect(ok("  www.example.org  ")).toBe("www.example.org");
  });

  it("converts internationalised names to punycode", () => {
    expect(ok("bücher.de")).toBe("xn--bcher-kva.de");
  });

  it.each(["127.0.0.1", "0x7f.1", "2130706433", "[::1]", "http://[::ffff:127.0.0.1]/", "10.0.0.1", "0177.0.0.1"])("refuses IP literal %s", (input) => {
    expect(err(input)).toMatch(/IP address/);
  });

  it.each(["app.localhost", "printer.local", "db.internal", "router.home.arpa", "x.test", "foo.example", "abc.onion", "nas.lan"])(
    "refuses reserved name %s",
    (input) => expect(err(input)).toMatch(/reserved/),
  );

  it("refuses ports, credentials and other schemes", () => {
    expect(err("example.com:8080")).toMatch(/port/);
    expect(err("https://user:pw@example.com")).toMatch(/user name/);
    expect(err("ftp://example.com")).toMatch(/http or https/);
    expect(err("file:///etc/passwd")).toMatch(/http or https/);
  });

  it("refuses single labels, bad characters and numeric TLDs", () => {
    expect(err("intranet")).toMatch(/full domain/);
    expect(err("localhost")).toMatch(/full domain/);
    expect(err("exa_mple.com")).toMatch(/letters, digits/);
    expect(err("-bad.example.com")).toMatch(/letters, digits/);
    expect(err("host.123")).toBeTruthy();
    expect(err("")).toMatch(/Enter a domain/);
    expect(err(`${"a".repeat(64)}.com`)).toMatch(/letters, digits/);
  });

  it("only lets the test harness through when its predicate says so", () => {
    expect(normalizeHostname("shop.aegis-e2e.test", (h) => h === "shop.aegis-e2e.test")).toEqual({ ok: true, hostname: "shop.aegis-e2e.test" });
    expect(normalizeHostname("other.test", (h) => h === "shop.aegis-e2e.test").ok).toBe(false);
  });
});

describe("ancestorNames", () => {
  it("lists the name and each parent down to two labels", () => {
    expect(ancestorNames("a.b.example.com")).toEqual(["a.b.example.com", "b.example.com", "example.com"]);
    expect(ancestorNames("example.com")).toEqual(["example.com"]);
  });
});
