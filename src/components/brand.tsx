import Link from "next/link";
import { SHIELD_PATH } from "@/components/shield";
import { cn } from "@/lib/utils";

export function BrandMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 100 120" className={cn("h-7 w-6", className)} aria-hidden="true">
      <path d={SHIELD_PATH} fill="var(--bronze)" />
      <path d="M50 22 L72 82 H61 L50 50 L39 82 H28 Z" fill="var(--background)" />
    </svg>
  );
}

export function Brand({ href = "/", className }: { href?: string; className?: string }) {
  return (
    <Link href={href} className={cn("inline-flex items-center gap-2.5 text-lg font-extrabold tracking-tight", className)}>
      <BrandMark />
      Aegis
    </Link>
  );
}
