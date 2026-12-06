"use client";

import { Eye, EyeOff, KeyRound, Mail } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { Logo } from "@/components/shell";
import { ApiError } from "@/lib/api";
import { homeFor, useSession } from "@/lib/session";

// Trang đăng nhập chỉ làm một việc: đăng nhập. Vai trò lấy từ tài khoản (API trả về), không chọn trên trang.
export default function LoginPage() {
  const s = useSession();
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [show, setShow] = useState(false);
  const [caps, setCaps] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (s.ready && s.me) router.replace(homeFor(s.me));
  }, [s.ready, s.me, router]);

  const onKey = (e: React.KeyboardEvent<HTMLInputElement>) => setCaps(e.getModifierState("CapsLock"));

  return (
    <div className="dark relative flex min-h-screen flex-col items-center justify-center overflow-hidden bg-bg px-5 py-12 text-ink [color-scheme:dark]">
      <div aria-hidden className="dot-grid pointer-events-none absolute inset-0" />
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0"
        style={{ background: "radial-gradient(520px 360px at 50% 34%, var(--glow-blue), transparent 70%), radial-gradient(900px 380px at 50% 110%, var(--glow-amber), transparent 70%)" }}
      />

      <main className="relative w-full max-w-[400px]">
        <Link href="/" className="mx-auto flex w-fit flex-col items-center gap-3" aria-label="AlertSense, trang giới thiệu">
          <Logo size={52} />
          <span className="font-display text-[22px] font-semibold tracking-[-0.01em]">AlertSense</span>
        </Link>

        <form
          className="mt-8 rounded-xl border border-line-strong bg-panel/85 p-7 shadow-[0_40px_90px_-40px_rgba(0,0,0,0.85)] backdrop-blur"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            setError(null);
            try {
              const me = await s.login(email.trim(), password);
              router.replace(homeFor(me));
            } catch (err) {
              setError(err instanceof ApiError && err.status === 401 ? "Email hoặc mật khẩu không đúng." : err instanceof ApiError ? err.message : "Không đăng nhập được.");
              setPassword("");
            } finally {
              setBusy(false);
            }
          }}
        >
          <h1 className="font-display text-[24px] font-semibold tracking-[-0.01em]">Đăng nhập</h1>

          <label className="mt-6 block text-[13px] text-ink-2" htmlFor="email">
            Email
          </label>
          <div className="relative mt-1.5">
            <Mail size={15} className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-muted" aria-hidden />
            <input
              id="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              type="email"
              autoComplete="username"
              autoFocus
              required
              className="h-11 w-full rounded-md border border-line-strong bg-panel-2 pr-3 pl-9 text-[14px]"
            />
          </div>

          <label className="mt-4 block text-[13px] text-ink-2" htmlFor="password">
            Mật khẩu
          </label>
          <div className="relative mt-1.5">
            <KeyRound size={15} className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-muted" aria-hidden />
            <input
              id="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={onKey}
              onKeyUp={onKey}
              type={show ? "text" : "password"}
              autoComplete="current-password"
              required
              className="h-11 w-full rounded-md border border-line-strong bg-panel-2 pr-10 pl-9 text-[14px]"
            />
            <button
              type="button"
              onClick={() => setShow((v) => !v)}
              className="absolute top-1/2 right-1.5 flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-[5px] text-muted hover:bg-panel hover:text-ink"
              aria-label={show ? "Ẩn mật khẩu" : "Hiện mật khẩu"}
              aria-pressed={show}
            >
              {show ? <EyeOff size={15} /> : <Eye size={15} />}
            </button>
          </div>
          {caps && <p className="mt-1.5 text-[13px] text-ne">Caps Lock đang bật.</p>}

          {error && (
            <p role="alert" className="mt-4 rounded-md border border-tp/35 bg-tp-soft px-3 py-2 text-[13px] text-tp">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={busy}
            className="mt-6 flex h-11 w-full items-center justify-center rounded-xl bg-signal text-[14.5px] font-medium text-on-signal transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {busy ? "Đang xác thực…" : "Đăng nhập"}
          </button>
        </form>

        <p className="mt-5 text-center text-[13px] text-muted">Quên mật khẩu? Liên hệ quản trị viên.</p>
      </main>
    </div>
  );
}
