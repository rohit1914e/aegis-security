import { Brand } from "@/components/brand";

export default function AuthLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="guilloche grid min-h-dvh lg:grid-cols-[1fr_minmax(0,32rem)]">
      <aside className="hidden flex-col justify-between border-r border-border p-10 lg:flex">
        <Brand />
        <div className="max-w-md">
          <p className="text-3xl leading-tight font-extrabold">Only domains you can prove are yours.</p>
          <p className="mt-3 text-muted-foreground">
            Aegis won&apos;t scan a site until you publish a DNS record or a file on it, and it never connects to private or internal addresses.
          </p>
        </div>
      </aside>
      <main className="flex flex-col justify-center px-4 py-12 sm:px-12">
        <div className="mb-10 lg:hidden">
          <Brand />
        </div>
        {children}
      </main>
    </div>
  );
}
