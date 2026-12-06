"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api, ApiError, setUnauthorizedHandler, tokenStore } from "./api";
import type { Me } from "./types";

type Theme = "dark" | "light";

interface Toast {
  id: number;
  text: string;
  tone: "ok" | "error";
}

interface Session {
  ready: boolean;
  me: Me | null;
  can: (permission: string) => boolean;
  login: (email: string, password: string) => Promise<Me>;
  logout: () => void;
  theme: Theme;
  toggleTheme: () => void;
  toasts: Toast[];
  toast: (text: string, tone?: Toast["tone"]) => void;
  fail: (err: unknown) => void;
}

const Ctx = createContext<Session | null>(null);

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
    /* storage bị chặn */
  }
};

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [ready, setReady] = useState(false);
  const [me, setMe] = useState<Me | null>(null);
  const [theme, setTheme] = useState<Theme>("light");
  const [toasts, setToasts] = useState<Toast[]>([]);

  const toast = useCallback((text: string, tone: Toast["tone"] = "ok") => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, text, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), tone === "error" ? 6000 : 3200);
  }, []);

  const logout = useCallback(() => {
    tokenStore.set(null);
    setMe(null);
  }, []);

  const fail = useCallback((err: unknown) => toast(err instanceof ApiError ? err.message : "Lỗi không xác định", "error"), [toast]);

  useEffect(() => {
    const t = readLS("as.theme");
    // Chưa chọn thì theo hệ điều hành; bấm đổi giao diện thì ghi lựa chọn và không theo OS nữa
    if (t === "light" || t === "dark") setTheme(t);
    else if (window.matchMedia?.("(prefers-color-scheme: dark)").matches) setTheme("dark");
    setUnauthorizedHandler(logout);
    if (!tokenStore.get()) {
      setReady(true);
      return;
    }
    api
      .me()
      .then(setMe)
      .catch(() => tokenStore.set(null))
      .finally(() => setReady(true));
    return () => setUnauthorizedHandler(null);
  }, [logout]);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    document.documentElement.style.colorScheme = theme;
  }, [theme]);

  const value = useMemo<Session>(
    () => ({
      ready,
      me,
      can: (p) => !!me?.permissions.includes(p),
      login: async (email, password) => {
        const res = await api.login(email, password);
        tokenStore.set(res.access_token);
        const who = await api.me();
        setMe(who);
        return who;
      },
      logout,
      theme,
      toggleTheme: () =>
        setTheme((t) => {
          const n: Theme = t === "dark" ? "light" : "dark";
          writeLS("as.theme", n);
          return n;
        }),
      toasts,
      toast,
      fail,
    }),
    [ready, me, logout, theme, toasts, toast, fail],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession() {
  const s = useContext(Ctx);
  if (!s) throw new Error("useSession ngoài SessionProvider");
  return s;
}

export const ROLE_LABEL = { tier1: "Tier-1", tier2: "Tier-2 / Lead", admin: "Admin" } as const;
// Trang chủ theo vai: Tier-2 / Lead "Cần duyệt", Tier-1 "Việc của tôi", Admin "Hệ thống".
// Tổng quan là trang mặc định; admin không có queue:read nên không mở được Tổng quan, vào Hệ thống
export const homeFor = (me: Me) => (me.permissions.includes("queue:read") ? "/overview" : me.permissions.includes("users:manage") ? "/system" : "/overview");
