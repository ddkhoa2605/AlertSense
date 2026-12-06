"use client";

import Link from "next/link";
import { homeFor, useSession } from "@/lib/session";
import { cx } from "./ui";

/** Nút vào ứng dụng: chưa đăng nhập thì tới /login, đã đăng nhập thì vào màn hình chính của vai trò. */
export function EntryLink({ variant = "primary", className }: { variant?: "primary" | "quiet"; className?: string }) {
  const s = useSession();
  const href = s.me ? homeFor(s.me) : "/login";
  const label = s.me ? (s.me.permissions.includes("queue:read") ? "Vào trang tổng quan" : "Vào trang quản trị") : "Đăng nhập";
  return (
    <Link
      href={href}
      className={cx(
        "inline-flex h-10 items-center justify-center rounded-xl px-4 text-[14px] font-medium whitespace-nowrap transition-colors",
        variant === "primary" ? "bg-signal text-on-signal hover:opacity-90" : "border border-line-strong text-ink hover:bg-panel-2",
        className,
      )}
    >
      {label}
    </Link>
  );
}
