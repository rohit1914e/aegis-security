/**
 * Lockfile and manifest parsers. Each returns exact (name, version) pairs in
 * OSV.dev's ecosystem naming; anything that isn't pinned to one version is
 * counted as skipped, because "which version is installed" can't be known.
 */

export type Ecosystem = "npm" | "PyPI" | "crates.io" | "Packagist";
export type Pkg = { name: string; version: string; ecosystem: Ecosystem };
export type Parsed = { ecosystem: Ecosystem; format: string; packages: Pkg[]; skipped: number };

export const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;
export const MAX_PACKAGES = 5000;

export class ParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ParseError";
  }
}

export const SUPPORTED_FILES = ["package-lock.json", "npm-shrinkwrap.json", "requirements.txt", "Pipfile.lock", "poetry.lock", "Cargo.lock", "composer.lock"];

function dedupe(pkgs: Pkg[]): Pkg[] {
  const seen = new Map<string, Pkg>();
  for (const p of pkgs) seen.set(`${p.ecosystem}|${p.name}|${p.version}`, p);
  return [...seen.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
}

function json(content: string, what: string): unknown {
  try {
    return JSON.parse(content);
  } catch {
    throw new ParseError(`That doesn't look like a valid ${what} (it isn't JSON).`);
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

export function parseNpmLock(content: string): Parsed {
  const data = json(content, "package-lock.json");
  if (!isObj(data) || typeof data.lockfileVersion !== "number") throw new ParseError("That isn't an npm lockfile (no lockfileVersion).");
  const out: Pkg[] = [];
  let skipped = 0;
  if (isObj(data.packages)) {
    // lockfileVersion 2 and 3: a flat map keyed by install path.
    for (const [path, entry] of Object.entries(data.packages)) {
      if (!path || !isObj(entry)) continue;
      if (entry.link) continue;
      const name = typeof entry.name === "string" ? entry.name : path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
      const version = typeof entry.version === "string" ? entry.version : "";
      if (!name || !/^\d/.test(version)) {
        skipped++;
        continue;
      }
      out.push({ name, version, ecosystem: "npm" });
    }
  } else if (isObj(data.dependencies)) {
    // lockfileVersion 1: a nested tree.
    const walk = (deps: Record<string, unknown>, depth: number) => {
      if (depth > 64) return;
      for (const [name, entry] of Object.entries(deps)) {
        if (!isObj(entry)) continue;
        const version = typeof entry.version === "string" ? entry.version : "";
        if (/^\d/.test(version)) out.push({ name, version, ecosystem: "npm" });
        else skipped++;
        if (isObj(entry.dependencies)) walk(entry.dependencies, depth + 1);
      }
    };
    walk(data.dependencies, 0);
  }
  return { ecosystem: "npm", format: "package-lock.json", packages: dedupe(out), skipped };
}

/** PEP 503 normalisation, which OSV uses for PyPI names. */
export const pypiName = (n: string) => n.toLowerCase().replace(/[-_.]+/g, "-");

export function parseRequirements(content: string): Parsed {
  const out: Pkg[] = [];
  let skipped = 0;
  // Join backslash continuations, then read one requirement per line.
  for (const rawLine of content.replace(/\\\r?\n/g, " ").split(/\r?\n/)) {
    const line = rawLine.replace(/(^|\s)#.*$/, "").trim();
    if (!line || line.startsWith("-")) continue;
    const req = line.split(";")[0].split(/\s--hash/)[0].trim();
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)\s*$/.exec(req);
    if (m && !m[2].includes("*")) out.push({ name: pypiName(m[1]), version: m[2], ecosystem: "PyPI" });
    else skipped++;
  }
  return { ecosystem: "PyPI", format: "requirements.txt", packages: dedupe(out), skipped };
}

export function parsePipfileLock(content: string): Parsed {
  const data = json(content, "Pipfile.lock");
  if (!isObj(data) || (!isObj(data.default) && !isObj(data.develop))) throw new ParseError("That isn't a Pipfile.lock (no default or develop section).");
  const out: Pkg[] = [];
  let skipped = 0;
  for (const section of [data.default, data.develop]) {
    if (!isObj(section)) continue;
    for (const [name, entry] of Object.entries(section)) {
      const v = isObj(entry) && typeof entry.version === "string" ? entry.version.replace(/^===?/, "") : "";
      if (v) out.push({ name: pypiName(name), version: v, ecosystem: "PyPI" });
      else skipped++;
    }
  }
  return { ecosystem: "PyPI", format: "Pipfile.lock", packages: dedupe(out), skipped };
}

/** poetry.lock and Cargo.lock share the [[package]] name/version layout. */
export function parseTomlPackages(content: string, ecosystem: "PyPI" | "crates.io", format: string): Parsed {
  const out: Pkg[] = [];
  let skipped = 0;
  const blocks = content.split(/^\[\[package\]\]\s*$/m).slice(1);
  if (blocks.length === 0) throw new ParseError(`That doesn't look like a ${format} (no [[package]] entries).`);
  for (const block of blocks) {
    const body = block.split(/^\[/m)[0];
    const name = /^name\s*=\s*"([^"]+)"/m.exec(body)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(body)?.[1];
    // Cargo path/git dependencies have no registry source and aren't in OSV.
    const fromRegistry = ecosystem !== "crates.io" || /^source\s*=\s*"registry\+/m.test(body);
    if (name && version && fromRegistry) out.push({ name: ecosystem === "PyPI" ? pypiName(name) : name, version, ecosystem });
    else skipped++;
  }
  return { ecosystem, format, packages: dedupe(out), skipped };
}

export function parseComposerLock(content: string): Parsed {
  const data = json(content, "composer.lock");
  if (!isObj(data) || !Array.isArray(data.packages)) throw new ParseError("That isn't a composer.lock (no packages list).");
  const out: Pkg[] = [];
  let skipped = 0;
  for (const p of [...(data.packages as unknown[]), ...((Array.isArray(data["packages-dev"]) ? data["packages-dev"] : []) as unknown[])]) {
    if (isObj(p) && typeof p.name === "string" && typeof p.version === "string" && /^v?\d/.test(p.version)) {
      out.push({ name: p.name, version: p.version.replace(/^v/, ""), ecosystem: "Packagist" });
    } else skipped++;
  }
  return { ecosystem: "Packagist", format: "composer.lock", packages: dedupe(out), skipped };
}

/** Picks a parser from the file name (case-insensitive), falling back to content sniffing. */
export function parseManifest(filename: string, content: string): Parsed {
  if (Buffer.byteLength(content) > MAX_UPLOAD_BYTES) throw new ParseError("That file is larger than 2 MB.");
  if (content.includes("\u0000")) throw new ParseError("That looks like a binary file, not a lockfile.");
  const base = filename.split(/[\\/]/).pop()!.toLowerCase();
  let parsed: Parsed;
  if (base === "package-lock.json" || base === "npm-shrinkwrap.json") parsed = parseNpmLock(content);
  else if (base === "pipfile.lock") parsed = parsePipfileLock(content);
  else if (base === "poetry.lock") parsed = parseTomlPackages(content, "PyPI", "poetry.lock");
  else if (base === "cargo.lock") parsed = parseTomlPackages(content, "crates.io", "Cargo.lock");
  else if (base === "composer.lock") parsed = parseComposerLock(content);
  else if (base.endsWith(".txt") && base.includes("requirement")) parsed = parseRequirements(content);
  else throw new ParseError(`Aegis can read ${SUPPORTED_FILES.join(", ")}. Rename the file if it's one of these.`);
  if (parsed.packages.length === 0) throw new ParseError("No pinned packages were found in that file.");
  if (parsed.packages.length > MAX_PACKAGES) throw new ParseError(`That file lists ${parsed.packages.length} packages; the limit is ${MAX_PACKAGES}.`);
  return parsed;
}
