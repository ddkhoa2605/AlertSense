"use client";

// Danh sách việc đang xem (thứ tự và bộ lọc lúc mở cụm) lưu trong sessionStorage, để trang cụm biết "cụm tiếp theo" và tự chuyển
// sang sau khi analyst quyết định. Chỉ lưu mã cụm; mỗi tab một danh sách.

import { useEffect, useState } from "react";

const KEY = "alertsense.worklist";

export type Worklist = { ids: string[]; from: string; label: string };

export function saveWorklist(w: Worklist) {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(w));
  } catch {
    /* sessionStorage bị chặn: bỏ qua, trang cụm chỉ mất nút "tiếp theo" */
  }
}

function readWorklist(): Worklist | null {
  try {
    const raw = sessionStorage.getItem(KEY);
    return raw ? (JSON.parse(raw) as Worklist) : null;
  } catch {
    return null;
  }
}

export type WorklistNav = { from: string; label: string; index: number; total: number; prev: string | null; next: string | null };

/** Vị trí của cụm `id` trong danh sách đã lưu; null nếu cụm không nằm trong danh sách (mở từ chỗ khác). */
export function useWorklistNav(id: string): WorklistNav | null {
  const [nav, setNav] = useState<WorklistNav | null>(null);
  useEffect(() => {
    const w = readWorklist();
    const i = w ? w.ids.indexOf(id) : -1;
    setNav(w && i >= 0 ? { from: w.from, label: w.label, index: i, total: w.ids.length, prev: w.ids[i - 1] ?? null, next: w.ids[i + 1] ?? null } : null);
  }, [id]);
  return nav;
}

export const clusterHref = (id: string) => `/clusters/${encodeURIComponent(id)}`;
