"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import { BarChart3, Bell, ChevronsUpDown, Globe, LayoutDashboard, LogOut, Menu, Package, Plus, Settings, Users } from "lucide-react";
import { Brand } from "@/components/brand";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { logoutAction } from "@/app/(auth)/actions";
import { ROLE_LABEL } from "@/lib/permissions";
import type { Role } from "@/generated/prisma/enums";
import { cn } from "@/lib/utils";

type Props = {
  workspace: { slug: string; name: string };
  workspaces: { slug: string; name: string }[];
  user: { name: string; email: string };
  role: Role;
  unread: number;
  children: React.ReactNode;
};

const ITEMS = [
  { href: "", label: "Overview", icon: LayoutDashboard },
  { href: "/domains", label: "Domains", icon: Globe, also: ["/scans"] },
  { href: "/dependencies", label: "Dependencies", icon: Package },
  { href: "/alerts", label: "Alerts", icon: Bell, badge: true },
  { href: "/analytics", label: "Analytics", icon: BarChart3 },
  { href: "/members", label: "Members", icon: Users },
  { href: "/settings", label: "Settings", icon: Settings },
];

function Nav({ slug, unread, onNavigate }: { slug: string; unread: number; onNavigate?: () => void }) {
  const pathname = usePathname();
  const base = `/w/${slug}`;
  return (
    <nav aria-label="Main">
      <ul className="grid gap-0.5">
        {ITEMS.map((item) => {
          const href = base + item.href;
          const active = item.href === "" ? pathname === base : pathname.startsWith(href) || (item.also ?? []).some((p) => pathname.startsWith(base + p));
          return (
            <li key={item.label}>
              <Link
                href={href}
                onClick={onNavigate}
                aria-current={active ? "page" : undefined}
                className={cn(
                  "flex items-center gap-3 rounded-md px-3 py-2 text-sm transition-colors",
                  active ? "bg-secondary font-semibold text-foreground" : "text-muted-foreground hover:bg-secondary/60 hover:text-foreground",
                )}
              >
                <item.icon className={cn("size-4", active && "text-bronze")} aria-hidden="true" />
                <span className="flex-1">{item.label}</span>
                {item.badge && unread > 0 && (
                  <span className="tabular rounded-full bg-sev-high/15 px-1.5 text-xs font-semibold text-sev-high" aria-label={`${unread} unread`}>
                    {unread}
                  </span>
                )}
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

function WorkspaceSwitcher({ workspace, workspaces }: Pick<Props, "workspace" | "workspaces">) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button className="flex w-full items-center justify-between gap-2 rounded-md border border-border bg-card px-3 py-2 text-left text-sm hover:bg-secondary">
          <span className="truncate font-semibold">{workspace.name}</span>
          <ChevronsUpDown className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
          <span className="sr-only">Switch workspace</span>
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-60">
        <DropdownMenuLabel>Workspaces</DropdownMenuLabel>
        {workspaces.map((w) => (
          <DropdownMenuItem key={w.slug} asChild>
            <Link href={`/w/${w.slug}`}>{w.name}</Link>
          </DropdownMenuItem>
        ))}
        <DropdownMenuSeparator />
        <DropdownMenuItem asChild>
          <Link href="/onboarding">
            <Plus aria-hidden="true" /> New workspace
          </Link>
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function Sidebar(props: Omit<Props, "children" | "user"> & { onNavigate?: () => void }) {
  return (
    <div className="flex h-full flex-col gap-6 overflow-y-auto p-4">
      <Brand href={`/w/${props.workspace.slug}`} className="px-2 pt-1" />
      <WorkspaceSwitcher workspace={props.workspace} workspaces={props.workspaces} />
      <Nav slug={props.workspace.slug} unread={props.unread} onNavigate={props.onNavigate} />
      <p className="mt-auto px-3 text-xs text-muted-foreground">
        Your role: <span className="text-foreground">{ROLE_LABEL[props.role]}</span>
      </p>
    </div>
  );
}

export function AppShell({ children, ...props }: Props) {
  const [open, setOpen] = useState(false);
  return (
    <div className="flex min-h-dvh">
      <aside className="sticky top-0 hidden h-dvh w-60 shrink-0 border-r border-sidebar-border bg-sidebar lg:block">
        <Sidebar {...props} />
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b border-border bg-background/85 px-4 backdrop-blur sm:px-6">
          <Sheet open={open} onOpenChange={setOpen}>
            <SheetTrigger asChild>
              <Button variant="ghost" size="icon" className="lg:hidden" aria-label="Open menu">
                <Menu />
              </Button>
            </SheetTrigger>
            <SheetContent side="left" className="w-72 bg-sidebar p-0">
              <SheetTitle className="sr-only">Navigation</SheetTitle>
              <Sidebar {...props} onNavigate={() => setOpen(false)} />
            </SheetContent>
          </Sheet>
          <span className="truncate font-semibold lg:hidden">{props.workspace.name}</span>
          <div className="ml-auto flex items-center gap-1">
            <Button asChild variant="ghost" size="icon" aria-label={props.unread ? `Alerts, ${props.unread} unread` : "Alerts"} className="relative">
              <Link href={`/w/${props.workspace.slug}/alerts`}>
                <Bell />
                {props.unread > 0 && <span className="absolute top-1.5 right-1.5 size-2 rounded-full bg-sev-high" aria-hidden="true" />}
              </Link>
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="ghost" className="gap-2 px-2" aria-label="Account menu">
                  <span className="grid size-7 place-items-center rounded-md bg-bronze/15 text-xs font-bold text-bronze">
                    {props.user.name
                      .split(" ")
                      .map((p) => p[0])
                      .slice(0, 2)
                      .join("")
                      .toUpperCase()}
                  </span>
                  <span className="hidden text-sm sm:inline">{props.user.name}</span>
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-56">
                <DropdownMenuLabel className="font-normal">
                  <span className="block text-sm font-semibold">{props.user.name}</span>
                  <span className="block truncate text-xs text-muted-foreground">{props.user.email}</span>
                </DropdownMenuLabel>
                <DropdownMenuSeparator />
                <form action={logoutAction}>
                  <DropdownMenuItem asChild>
                    <button type="submit" className="w-full">
                      <LogOut aria-hidden="true" /> Sign out
                    </button>
                  </DropdownMenuItem>
                </form>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>
        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 lg:px-10 lg:py-8">{children}</main>
      </div>
    </div>
  );
}
