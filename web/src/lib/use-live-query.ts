"use client";

import { useCallback, useEffect, useRef, useState } from "react";

/** Poll while visible; keep the last snapshot on errors and ignore superseded responses. */
export function useLiveQuery<T>(read: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null);
  const [updated, setUpdated] = useState<Date | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const version = useRef(0);
  const pending = useRef(false);

  const refresh = useCallback(async (background = false) => {
    if (background && pending.current) return;
    const id = ++version.current;
    pending.current = true;
    if (!background) setLoading(true);
    try {
      const result = await read();
      if (id !== version.current) return;
      setData(result);
      setUpdated(new Date());
      setError(null);
    } catch (err) {
      if (id === version.current) setError(err instanceof Error ? err.message : "Không tải được dữ liệu");
    } finally {
      if (id === version.current) {
        pending.current = false;
        setLoading(false);
      }
    }
  }, [read]);

  useEffect(() => {
    void refresh();
    function poll() {
      if (document.visibilityState === "visible") void refresh(true);
    }
    const timer = window.setInterval(poll, 2000);
    document.addEventListener("visibilitychange", poll);
    return () => {
      ++version.current;
      pending.current = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", poll);
    };
  }, [refresh]);

  return { data, updated, error, loading, refresh };
}
