import Link from "next/link";
import { Brand } from "@/components/brand";
import { Shield } from "@/components/shield";
import { Button } from "@/components/ui/button";
import { getCurrentUser } from "@/lib/auth";

const POINTS = [
  { title: "Proves ownership first", body: "A domain is scanned only after you publish a DNS record or a file on it. Ownership is re-checked every day, and scanning stops if it lapses." },
  { title: "Real checks, shown with evidence", body: "TLS and certificate, security headers, cookie flags, DNS and email authentication. Every finding shows what was observed and how to fix it." },
  { title: "Dependencies against OSV", body: "Upload a lockfile and each pinned package is checked against the public OSV database. Severity comes from CVSS, never guessed." },
  { title: "Alerts that don't repeat", body: "New issues, removed headers, score drops, expiring certificates and new vulnerabilities each alert once." },
];

export default async function Home() {
  const user = await getCurrentUser();
  return (
    <div className="guilloche min-h-dvh">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-4 py-5 sm:px-6">
        <Brand />
        <nav className="flex items-center gap-2">
          {user ? (
            <Button asChild><Link href="/w">Open dashboard</Link></Button>
          ) : (
            <>
              <Button asChild variant="ghost"><Link href="/login">Sign in</Link></Button>
              <Button asChild><Link href="/register">Create account</Link></Button>
            </>
          )}
        </nav>
      </header>
      <main className="mx-auto max-w-6xl px-4 pb-24 pt-12 sm:px-6">
        <div className="grid items-center gap-12 md:grid-cols-[1.3fr_1fr]">
          <div>
            <h1 className="text-balance text-4xl font-extrabold tracking-tight sm:text-6xl">Know what an attacker would see on your sites.</h1>
            <p className="mt-5 max-w-xl text-lg text-muted-foreground">
              Aegis checks the domains you own for weak TLS, missing headers, loose cookies and vulnerable dependencies, then tells you what changed since the last scan.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Button asChild size="lg"><Link href="/register">Start for free</Link></Button>
              <Button asChild size="lg" variant="outline"><Link href="/login">Sign in</Link></Button>
            </div>
          </div>
          <div className="flex justify-center">
            <Shield grade="A" score={96} size={220} label="Example grade" />
          </div>
        </div>
        <ul className="mt-20 grid gap-4 sm:grid-cols-2">
          {POINTS.map((p) => (
            <li key={p.title} className="rounded-xl border border-border bg-card p-6">
              <h2 className="text-lg font-bold">{p.title}</h2>
              <p className="mt-2 text-muted-foreground">{p.body}</p>
            </li>
          ))}
        </ul>
      </main>
      <footer className="border-t border-border px-4 py-6 text-center text-sm text-muted-foreground">Aegis, a portfolio project by Rohit A. Only scan sites you own.</footer>
    </div>
  );
}
