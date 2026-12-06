"use client";

import { BellOff, ChevronDown, Database, FileClock, History, LayoutDashboard, ListChecks, Server, Split, ChevronRight, CircleAlert, CircleCheck, ClipboardList, Inbox, LogOut, Menu as MenuIcon, MessageSquareText, Moon, Network, PanelLeftClose, PanelLeftOpen, ShieldCheck, Sun, Users, X } from "lucide-react";
import Image from "next/image";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { ROLE_LABEL, homeFor, useSession } from "@/lib/session";
import { api } from "@/lib/api";
import { CommandPalette } from "./command";
import { Avatar, Menu, MenuItem, cx } from "./ui";

interface NavItem {
  href: string;
  label: string;
  icon: typeof Inbox;
  permission: string;
  /** Ẩn khi người dùng có quyền này (ví dụ trang chủ Tier-1 không hiện cho Tier-2). */
  hideIf?: string;
  /** Số việc đang chờ hiện cạnh mục (hàng đợi hiệu lực, chưa đóng). */
  count?: "tier1" | "tier2";
}

// Chỉ màn hình có API thật (C2.1–C2.3, 6.8). Duyệt chặn IP, eval là việc sau demo.
const NAV: { group: string; items: NavItem[] }[] = [
  {
    group: "Vận hành",
    items: [
      { href: "/overview", label: "Tổng quan", icon: LayoutDashboard, permission: "queue:read" },
      { href: "/review", label: "Cần duyệt", icon: ListChecks, permission: "action:approve", count: "tier2" },
      { href: "/my-work", label: "Việc của tôi", icon: ListChecks, permission: "verdict:review", hideIf: "action:approve", count: "tier1" },
      { href: "/queue", label: "Hàng đợi cảnh báo", icon: Inbox, permission: "queue:read" },
      { href: "/incidents", label: "Sự cố", icon: Network, permission: "queue:read" },
    ],
  },
  {
    group: "Cải tiến",
    items: [
      { href: "/feedback", label: "Phản hồi analyst", icon: MessageSquareText, permission: "eval:read" },
      { href: "/policy", label: "Duyệt policy", icon: ShieldCheck, permission: "policy:approve" },
      { href: "/context", label: "Context Registry", icon: Database, permission: "context:read" },
    ],
  },
  // Admin: nhóm theo mục đích. Theo dõi = hệ thống có chạy ổn không; Cấu hình triage = cụm đi đường nào;
  // Truy cập & nhật ký = ai được làm gì, ai đã đổi gì.
  {
    group: "Theo dõi",
    items: [{ href: "/system", label: "Hệ thống", icon: Server, permission: "users:manage" }],
  },
  {
    group: "Cấu hình triage",
    items: [
      { href: "/routing", label: "Routing", icon: Split, permission: "routing:configure" },
      { href: "/suppression", label: "Suppression", icon: BellOff, permission: "suppression:manage" },
      { href: "/policies", label: "Phiên bản policy", icon: FileClock, permission: "users:manage" },
    ],
  },
  {
    group: "Truy cập & nhật ký",
    items: [
      { href: "/users", label: "Tài khoản", icon: Users, permission: "users:manage" },
      { href: "/audit", label: "Audit log", icon: ClipboardList, permission: "audit:read" },
      { href: "/audit", label: "Nhật ký thay đổi", icon: History, permission: "users:manage", hideIf: "audit:read" },
    ],
  },
];

const visibleNav = (can: (p: string) => boolean) => NAV.flatMap((g) => g.items).filter((n) => can(n.permission) && !(n.hideIf && can(n.hideIf)));

/** Đếm việc đang chờ cho mục có `count`; đọc lại mỗi phút (API lọc phía server, trả total). */
function useQueueCounts(enabled: { tier1: boolean; tier2: boolean }) {
  const [counts, setCounts] = useState<{ tier1?: number; tier2?: number }>({});
  useEffect(() => {
    if (!enabled.tier1 && !enabled.tier2) return;
    const read = () => {
      for (const route of ["tier1", "tier2"] as const)
        if (enabled[route])
          api
            .clusters({ route, status: "open", triaged: true, limit: 1 })
            .then((p) => setCounts((c) => ({ ...c, [route]: p.total })))
            .catch(() => undefined);
    };
    read();
    const t = window.setInterval(read, 60000);
    return () => window.clearInterval(t);
  }, [enabled.tier1, enabled.tier2]);
  return counts;
}

const CRUMB: Record<string, string> = {
  review: "Cần duyệt",
  "my-work": "Việc của tôi",
  system: "Hệ thống",
  overview: "Tổng quan",
  queue: "Hàng đợi cảnh báo",
  clusters: "Hàng đợi cảnh báo",
  feedback: "Phản hồi analyst",
  policy: "Duyệt policy",
  incidents: "Sự cố",
  audit: "Audit log",
  users: "Tài khoản",
  routing: "Routing",
  suppression: "Suppression",
  policies: "Phiên bản policy",
  context: "Context Registry",
};

const readLS = (k: string) => {
  try {
    return localStorage.getItem(k);
  } catch {
    return null;
  }
};
const writeLS = (k: string, v: string) => {
  try {
    localStorage.setItem(k, v);
  } catch {
    /* ignore */
  }
};

export function Shell({ children }: { children: React.ReactNode }) {
  const s = useSession();
  const path = usePathname();
  const router = useRouter();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => setCollapsed(readLS("as.sidebar") === "collapsed"), []);
  useEffect(() => setMobileOpen(false), [path]);
  useEffect(() => {
    if (s.ready && !s.me) router.replace("/login");
  }, [s.ready, s.me, router]);

  if (!s.ready || !s.me) return <div className="min-h-screen" />;

  const toggle = () =>
    setCollapsed((c) => {
      writeLS("as.sidebar", c ? "expanded" : "collapsed");
      return !c;
    });

  return (
    <div className="flex min-h-screen">
      <aside className={cx("sticky top-0 hidden h-screen shrink-0 border-r border-line bg-panel-2 transition-[width] duration-200 lg:block", collapsed ? "w-[76px]" : "w-[264px]")}>
        <Sidebar collapsed={collapsed} onToggle={toggle} />
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div className="absolute inset-0 bg-black/30" onClick={() => setMobileOpen(false)} />
          <aside className="rise-in absolute top-0 left-0 h-full w-[272px] border-r border-line bg-panel-2">
            <Sidebar collapsed={false} onClose={() => setMobileOpen(false)} />
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <Header onMenu={() => setMobileOpen(true)} />
        <main className="mx-auto w-full max-w-[1360px] flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-7">{children}</main>
      </div>
      <Toasts />
    </div>
  );
}

function Sidebar({ collapsed, onToggle, onClose }: { collapsed: boolean; onToggle?: () => void; onClose?: () => void }) {
  const s = useSession();
  const path = usePathname();
  const visible = visibleNav(s.can);
  const counts = useQueueCounts({ tier1: visible.some((n) => n.count === "tier1"), tier2: visible.some((n) => n.count === "tier2") });

  return (
    <div className="flex h-full flex-col">
      <div className={cx("flex h-16 items-center", collapsed ? "justify-center px-0" : "justify-between px-5")}>
        <Link href={homeFor(s.me!)} className="flex items-center gap-2.5" aria-label="AlertSense, về trang chính">
          <Logo />
          {!collapsed && (
            <span className="leading-tight">
              <span className="block text-[16px] font-semibold tracking-[-0.01em]">AlertSense</span>
              <span className="block text-[13px] text-muted">SOC triage · Wazuh</span>
            </span>
          )}
        </Link>
        {onClose ? (
          <button onClick={onClose} className="rounded-sm p-1.5 text-muted hover:bg-panel-2 hover:text-ink" aria-label="Đóng menu">
            <X size={16} />
          </button>
        ) : (
          !collapsed && (
            <button onClick={onToggle} className="flex h-8 w-8 items-center justify-center rounded-sm border border-line-strong bg-panel text-ink-2 hover:text-ink" aria-label="Thu gọn sidebar" title="Thu gọn sidebar">
              <PanelLeftClose size={16} />
            </button>
          )
        )}
      </div>

      <div className={cx("h-px bg-line-strong/70", collapsed ? "mx-4" : "mx-5")} aria-hidden />

      <nav className={cx("flex-1 overflow-y-auto pt-4 pb-3", collapsed ? "px-3" : "px-4")} aria-label="Điều hướng chính">
        {NAV.map((g, gi) => {
          const items = g.items.filter((n) => visible.includes(n));
          if (items.length === 0) return null;
          return (
            <div key={g.group} className={cx(gi > 0 && "mt-3 border-t border-line pt-3")}>
              {!collapsed && <div className="mb-1.5 px-3 text-[13px] font-medium text-muted">{g.group}</div>}
              <ul className="space-y-1">
                {items.map((n) => {
                  const active = path.startsWith(n.href) || (n.href === "/queue" && path.startsWith("/clusters"));
                  return (
                    <li key={`${n.href}:${n.label}`} className="group relative">
                      <Link
                        href={n.href}
                        aria-current={active ? "page" : undefined}
                        aria-label={collapsed ? n.label : undefined}
                        className={cx(
                          "relative flex h-11 items-center gap-3 rounded-lg text-[14.5px] transition-colors",
                          collapsed ? "justify-center" : "px-3",
                          active ? "bg-signal font-semibold text-on-signal shadow-[0_1px_2px_rgba(47,91,234,0.25),0_4px_12px_rgba(47,91,234,0.18)]" : "text-ink-2 hover:bg-panel/70 hover:text-ink",
                        )}
                      >
                        <n.icon size={19} strokeWidth={active ? 2 : 1.6} className={active ? "text-on-signal" : "text-muted group-hover:text-ink-2"} />
                        {!collapsed && <span className="flex-1 truncate">{n.label}</span>}
                        {!collapsed && n.count && counts[n.count] !== undefined && (
                          <span className={cx("rounded-[4px] px-1.5 text-[13px] font-medium tabular-nums", active ? "bg-on-signal/20 text-on-signal" : "bg-panel-2 text-ink-2 ring-1 ring-line")}>{counts[n.count]}</span>
                        )}
                      </Link>
                      {collapsed && (
                        <span className="pointer-events-none absolute top-1/2 left-[calc(100%+12px)] z-50 hidden -translate-y-1/2 rounded-sm bg-ink px-2 py-1 text-[13px] whitespace-nowrap text-panel group-hover:block">
                          {n.label}
                        </span>
                      )}
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </nav>

      <div className="p-4">
        {collapsed ? (
          <button onClick={onToggle} className="mx-auto flex h-9 w-9 items-center justify-center rounded-sm border border-line-strong bg-panel text-ink-2 hover:text-ink" aria-label="Mở rộng sidebar" title="Mở rộng sidebar">
            <PanelLeftOpen size={16} />
          </button>
        ) : (
          <div className="rounded-sm bg-panel px-3.5 py-3 ring-1 ring-line">
            <div className="text-[13px] font-semibold">Nguồn: AIT-ADS, tập dev</div>
            <div className="mt-1 font-mono text-[13px] text-ink-2">russellmitchell · shaw</div>
          </div>
        )}
      </div>
    </div>
  );
}

function Header({ onMenu }: { onMenu: () => void }) {
  const s = useSession();
  const path = usePathname();
  const router = useRouter();
  const parts = path.split("/").filter(Boolean);
  // Admin xem /audit ở dạng thu hẹp (chỉ thay đổi cấu hình), tên trang khác
  const section = parts[0] === "audit" && !s.can("audit:read") ? "Nhật ký thay đổi" : (CRUMB[parts[0]] ?? "");
  const sectionHref = parts[0] === "clusters" ? "/queue" : `/${parts[0]}`;
  const leaf = parts.length > 1 ? decodeURIComponent(parts[1]) : null;
  const me = s.me!;

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-line bg-panel/95 px-4 backdrop-blur sm:px-6 lg:px-8">
      <button onClick={onMenu} className="-ml-1 rounded-md p-1.5 text-muted hover:bg-panel-2 hover:text-ink lg:hidden" aria-label="Mở menu">
        <MenuIcon size={18} />
      </button>

      <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1.5 text-[13.5px]">
        <Link href={sectionHref} className={cx("truncate", leaf ? "text-muted hover:text-ink" : "font-medium")}>
          {section}
        </Link>
        {leaf && (
          <>
            <ChevronRight size={14} className="shrink-0 text-muted" />
            <span className="truncate font-mono font-medium">{leaf}</span>
          </>
        )}
      </nav>

      <div className="ml-auto flex items-center gap-2">
        <CommandPalette pages={visibleNav(s.can)} />
        <Menu
          label="Tài khoản và tuỳ chọn"
          trigger={(open) => (
            <span className={cx("flex items-center gap-2.5 rounded-xl py-1 pr-2 pl-1 transition-colors hover:bg-panel-2", open && "bg-panel-2")}>
              <Avatar name={me.display_name} size={30} />
              <span className="hidden text-left leading-tight sm:block">
                <span className="block text-[13px] font-medium">{me.display_name}</span>
                <span className="block text-[13px] text-muted">{ROLE_LABEL[me.role]}</span>
              </span>
              <ChevronDown size={14} className="text-muted" />
            </span>
          )}
        >
          {(close) => (
            <>
              <div className="flex items-center gap-2.5 px-2.5 pt-1.5 pb-2.5">
                <Avatar name={me.display_name} size={34} />
                <div className="min-w-0 leading-tight">
                  <div className="truncate text-[13.5px] font-medium">{me.display_name}</div>
                  <div className="truncate text-[13px] text-muted">{me.email}</div>
                </div>
              </div>
              <div className="my-1 h-px bg-line" />
              <MenuItem icon={s.theme === "dark" ? <Sun size={14} /> : <Moon size={14} />} onClick={s.toggleTheme}>
                Giao diện {s.theme === "dark" ? "sáng" : "tối"}
              </MenuItem>
              <MenuItem
                icon={<LogOut size={14} />}
                onClick={() => {
                  close();
                  s.logout();
                  router.replace("/login");
                }}
              >
                Đăng xuất
              </MenuItem>
            </>
          )}
        </Menu>
      </div>
    </header>
  );
}

function Toasts() {
  const { toasts } = useSession();
  return (
    <div className="pointer-events-none fixed right-4 bottom-4 z-50 flex w-[min(380px,90vw)] flex-col gap-2" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={cx("rise-in pointer-events-auto flex items-start gap-2.5 rounded-xl border bg-panel px-3.5 py-3 text-[13px]", t.tone === "error" ? "border-tp/40" : "border-line-strong")}>
          {t.tone === "error" ? <CircleAlert size={16} className="mt-0.5 shrink-0 text-tp" /> : <CircleCheck size={16} className="mt-0.5 shrink-0 text-signal" />}
          {t.text}
        </div>
      ))}
    </div>
  );
}

export function Logo({ size = 30 }: { size?: number }) {
  return <Image src="/images/logo.png" alt="" width={size} height={size} priority className="shrink-0" aria-hidden />;
}
