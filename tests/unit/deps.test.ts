import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cvss3BaseScore, roundUp, severityFromScore } from "@/lib/deps/cvss";
import { fixedVersions, httpOsvClient, OsvError, rate, type OsvRecord } from "@/lib/deps/osv";
import { parseManifest, ParseError, parseRequirements } from "@/lib/deps/parse";
import { startHttp, type TestServer } from "../helpers/servers";

describe("CVSS 3.x base score", () => {
  it.each([
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8],
    ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9],
    ["CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5],
    ["CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:L/A:N", 5.5],
    ["CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0],
  ])("%s = %d", (vector, score) => expect(cvss3BaseScore(vector)).toBe(score));

  it("refuses malformed or non-v3 vectors", () => {
    for (const v of ["", "CVSS:2.0/AV:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"]) {
      expect(cvss3BaseScore(v)).toBeNull();
    }
  });

  it("rounds up as the specification does and maps ratings", () => {
    expect(roundUp(4.02)).toBe(4.1);
    expect(roundUp(4.0)).toBe(4.0);
    expect(roundUp(4.000000000000001)).toBe(4.0);
    expect([9.0, 7.0, 6.9, 4.0, 3.9, 0].map(severityFromScore)).toEqual(["CRITICAL", "HIGH", "MEDIUM", "MEDIUM", "LOW", "INFO"]);
  });
});

describe("manifest parsers", () => {
  it("reads package-lock v3, including nested and scoped packages, and skips links", () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { name: "app", version: "1.0.0" },
        "node_modules/lodash": { version: "4.17.20" },
        "node_modules/@babel/core": { version: "7.20.0" },
        "node_modules/a/node_modules/lodash": { version: "4.17.21" },
        "node_modules/local": { link: true, resolved: "../local" },
        "node_modules/gitdep": { version: "git+https://example.com/x.git" },
        "node_modules/alias": { name: "real-name", version: "2.0.0" },
      },
    });
    const p = parseManifest("package-lock.json", lock);
    expect(p.ecosystem).toBe("npm");
    expect(p.packages.map((x) => `${x.name}@${x.version}`)).toEqual(["@babel/core@7.20.0", "lodash@4.17.20", "lodash@4.17.21", "real-name@2.0.0"]);
    expect(p.skipped).toBe(1);
  });

  it("reads a lockfileVersion 1 tree", () => {
    const lock = JSON.stringify({ lockfileVersion: 1, dependencies: { minimist: { version: "0.0.8", dependencies: { deep: { version: "1.0.0" } } } } });
    expect(parseManifest("npm-shrinkwrap.json", lock).packages.map((x) => x.name)).toEqual(["deep", "minimist"]);
  });

  it("reads pinned requirements and counts unpinned ones as skipped", () => {
    const p = parseRequirements(
      [
        "# comment",
        "Django==3.2.0",
        "requests[security] == 2.19.1 ; python_version >= '3'",
        "PyYAML==5.3 \\",
        "    --hash=sha256:abc",
        "flask>=2.0",
        "numpy",
        "-r other.txt",
        "-e git+https://example.com/x.git#egg=x",
        "Jinja2===2.10",
        "pkg==1.*",
      ].join("\n"),
    );
    expect(p.packages.map((x) => `${x.name}@${x.version}`)).toEqual(["django@3.2.0", "jinja2@2.10", "pyyaml@5.3", "requests@2.19.1"]);
    expect(p.skipped).toBe(3);
  });

  it("reads Pipfile.lock, poetry.lock, Cargo.lock and composer.lock", () => {
    expect(parseManifest("Pipfile.lock", JSON.stringify({ default: { Flask: { version: "==1.0" } }, develop: { pytest: { version: "==7.0.0" } } })).packages).toHaveLength(2);
    const poetry = '[[package]]\nname = "Werkzeug"\nversion = "2.0.0"\n\n[package.dependencies]\nfoo = "*"\n\n[[package]]\nname = "idna"\nversion = "2.8"\n';
    expect(parseManifest("poetry.lock", poetry).packages.map((x) => `${x.name}@${x.version}`)).toEqual(["idna@2.8", "werkzeug@2.0.0"]);
    const cargo =
      '[[package]]\nname = "app"\nversion = "0.1.0"\n\n[[package]]\nname = "smallvec"\nversion = "1.6.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n';
    const c = parseManifest("Cargo.lock", cargo);
    expect(c.packages).toEqual([{ name: "smallvec", version: "1.6.0", ecosystem: "crates.io" }]);
    expect(c.skipped).toBe(1);
    const composer = JSON.stringify({ packages: [{ name: "guzzlehttp/guzzle", version: "v7.4.0" }], "packages-dev": [{ name: "x/y", version: "dev-main" }] });
    const pc = parseManifest("composer.lock", composer);
    expect(pc.packages).toEqual([{ name: "guzzlehttp/guzzle", version: "7.4.0", ecosystem: "Packagist" }]);
    expect(pc.skipped).toBe(1);
  });

  it("explains unsupported, empty, binary and oversized files", () => {
    expect(() => parseManifest("yarn.lock", "x")).toThrow(ParseError);
    expect(() => parseManifest("package-lock.json", "{not json")).toThrow(/isn't JSON/);
    expect(() => parseManifest("package-lock.json", "{}")).toThrow(/lockfileVersion/);
    expect(() => parseManifest("requirements.txt", "flask>=1\n")).toThrow(/No pinned packages/);
    expect(() => parseManifest("requirements.txt", "a==1\u0000")).toThrow(/binary/);
    expect(() => parseManifest("requirements.txt", "a==1\n".repeat(600_000))).toThrow(/2 MB/);
  });
});

describe("OSV rating", () => {
  const pkg = { name: "lodash", version: "4.17.20", ecosystem: "npm" as const };
  const base: OsvRecord = { id: "GHSA-1", affected: [{ package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }] };

  it("computes the score from a CVSS v3 vector, preferring the package-level one", () => {
    expect(rate({ ...base, severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" }] }, pkg)).toMatchObject({
      severity: "HIGH",
      score: 7.2,
      source: "CVSS 3.1",
    });
    const specific = { ...base, severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }] };
    specific.affected = [{ ...base.affected![0], severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N" }] }];
    expect(rate(specific, pkg).score).toBe(5.9);
  });

  it("falls back to the advisory label, then flags malicious packages, then marks unrated", () => {
    expect(rate({ ...base, database_specific: { severity: "MODERATE" } }, pkg)).toMatchObject({ severity: "MEDIUM", score: null });
    expect(rate({ ...base, id: "MAL-2025-1" }, pkg).severity).toBe("CRITICAL");
    const v4 = rate({ ...base, severity: [{ type: "CVSS_V4", score: "CVSS:4.0/AV:N" }] }, pkg);
    expect(v4).toMatchObject({ severity: "MEDIUM", score: null, vector: "CVSS:4.0/AV:N" });
    expect(v4.source).toMatch(/Unrated/);
  });

  it("lists fixed versions for the matching package only", () => {
    const r: OsvRecord = {
      id: "X",
      affected: [
        { package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] },
        { package: { name: "lodash", ecosystem: "PyPI" }, ranges: [{ type: "ECOSYSTEM", events: [{ fixed: "9.9" }] }] },
      ],
    };
    expect(fixedVersions(r, pkg)).toEqual(["4.17.21"]);
  });
});

describe("OSV HTTP client against a local mock", () => {
  let server: TestServer;
  const seen: { path: string; body: unknown }[] = [];
  beforeAll(async () => {
    server = await startHttp((req, res) => {
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        const body = raw ? JSON.parse(raw) : null;
        seen.push({ path: req.url ?? "", body });
        res.setHeader("content-type", "application/json");
        if (req.url === "/v1/querybatch") {
          const queries = (body as { queries: { package: { name: string }; page_token?: string }[] }).queries;
          return res.end(
            JSON.stringify({
              results: queries.map((q) =>
                q.package.name === "lodash"
                  ? q.page_token
                    ? { vulns: [{ id: "GHSA-page2" }] }
                    : { vulns: [{ id: "GHSA-a" }, { id: "GHSA-b" }], next_page_token: "t1" }
                  : {},
              ),
            }),
          );
        }
        if (req.url?.startsWith("/v1/vulns/GHSA-")) return res.end(JSON.stringify({ id: req.url.split("/").pop(), summary: "x" }));
        res.statusCode = 503;
        res.end("{}");
      });
    });
  });
  afterAll(() => server.close());

  it("batches queries, follows per-query page tokens, and fetches records", async () => {
    const client = httpOsvClient(`http://127.0.0.1:${server.port}`);
    const ids = await client.queryBatch([
      { name: "lodash", version: "4.17.20", ecosystem: "npm" },
      { name: "left-pad", version: "1.0.0", ecosystem: "npm" },
    ]);
    expect(ids).toEqual([["GHSA-a", "GHSA-b", "GHSA-page2"], []]);
    const first = seen.find((s) => s.path === "/v1/querybatch")!.body as { queries: unknown[] };
    expect(first.queries[0]).toEqual({ package: { name: "lodash", ecosystem: "npm" }, version: "4.17.20" });
    expect((await client.getVuln("GHSA-a")).id).toBe("GHSA-a");
  });

  it("raises a clear error when OSV is down or the id is odd", async () => {
    const client = httpOsvClient(`http://127.0.0.1:${server.port}`);
    await expect(client.getVuln("../../etc")).rejects.toBeInstanceOf(OsvError);
    await expect(client.getVuln("PYSEC-1")).rejects.toThrow(/503/);
    await expect(httpOsvClient("http://127.0.0.1:1").queryBatch([{ name: "a", version: "1", ecosystem: "npm" }])).rejects.toThrow(/Couldn't reach OSV/);
  });
});
