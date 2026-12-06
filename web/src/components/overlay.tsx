"use client";

// Lớp bọc Radix UI (headless: bàn phím, focus, aria do Radix lo) theo token của app: card / sheet bo 12px,
// control nhỏ 4–6px, không dạng pill. Dùng cho trang chi tiết cụm thay vì đổ hết chữ ra trang.

import { ChevronDown, X } from "lucide-react";
import { Accordion as A, Dialog, DropdownMenu, Popover, Tooltip } from "radix-ui";
import { cx } from "@/components/ui";

/* ───────────── Sheet: panel trượt từ phải (Dialog) ───────────── */

export function Sheet({
  open,
  onOpenChange,
  title,
  sub,
  width = "w-[min(640px,100vw)]",
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: React.ReactNode;
  sub?: React.ReactNode;
  width?: string;
  children: React.ReactNode;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="anim-fade fixed inset-0 z-50 bg-black/30" />
        <Dialog.Content
          className={cx("anim-sheet fixed top-0 right-0 z-50 flex h-full flex-col border-l border-line-strong bg-panel text-ink shadow-xl focus:outline-none", width)}
        >
          <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
            <div className="min-w-0">
              <Dialog.Title className="text-[16px] font-semibold">{title}</Dialog.Title>
              {sub ? <Dialog.Description className="mt-0.5 text-[13px] text-muted">{sub}</Dialog.Description> : <Dialog.Description className="sr-only">Chi tiết</Dialog.Description>}
            </div>
            <Dialog.Close className="rounded-md p-1 text-muted hover:bg-panel-2 hover:text-ink focus-visible:outline-2 focus-visible:outline-signal" aria-label="Đóng (Esc)">
              <X size={16} />
            </Dialog.Close>
          </header>
          <div className="min-h-0 flex-1 overflow-auto">{children}</div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/* ───────────── Popover: bấm một mục để xem chi tiết ───────────── */

export function Pop({ trigger, children, width = "w-[min(380px,92vw)]", align = "start", side = "bottom" }: { trigger: React.ReactNode; children: React.ReactNode; width?: string; align?: "start" | "center" | "end"; side?: "top" | "right" | "bottom" | "left" }) {
  return (
    <Popover.Root>
      <Popover.Trigger asChild>{trigger}</Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          align={align}
          side={side}
          sideOffset={6}
          collisionPadding={12}
          className={cx("anim-pop z-50 rounded-xl border border-line-strong bg-panel p-4 text-[13px] text-ink shadow-lg focus:outline-none", width)}
        >
          {children}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

/* ───────────── Tooltip: chú thích ngắn cho icon / chip ───────────── */

export function Tip({ label, children }: { label: React.ReactNode; children: React.ReactNode }) {
  return (
    <Tooltip.Provider delayDuration={250}>
      <Tooltip.Root>
        <Tooltip.Trigger asChild>{children}</Tooltip.Trigger>
        <Tooltip.Portal>
          <Tooltip.Content sideOffset={5} className="anim-pop z-[60] max-w-[300px] rounded-md bg-ink px-2.5 py-1.5 text-[13px] leading-snug text-panel shadow-md">
            {label}
          </Tooltip.Content>
        </Tooltip.Portal>
      </Tooltip.Root>
    </Tooltip.Provider>
  );
}

/* ───────────── Dropdown menu ───────────── */

export function DropMenu({ trigger, items, label }: { trigger: React.ReactNode; label: string; items: { label: React.ReactNode; icon?: React.ReactNode; onSelect: () => void; disabled?: boolean }[] }) {
  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild aria-label={label}>
        {trigger}
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content align="end" sideOffset={6} className="anim-pop z-50 min-w-[220px] rounded-xl border border-line-strong bg-panel p-1 text-[13px] shadow-lg">
          {items.map((it, i) => (
            <DropdownMenu.Item
              key={i}
              disabled={it.disabled}
              onSelect={it.onSelect}
              className="flex cursor-pointer items-center gap-2 rounded-md px-2.5 py-2 outline-none select-none data-[disabled]:opacity-50 data-[highlighted]:bg-panel-2"
            >
              {it.icon}
              {it.label}
            </DropdownMenu.Item>
          ))}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}

/* ───────────── Accordion ───────────── */

export function Accordion({ value, onValueChange, children }: { value: string[]; onValueChange: (v: string[]) => void; children: React.ReactNode }) {
  return (
    <A.Root type="multiple" value={value} onValueChange={onValueChange} className="divide-y divide-line">
      {children}
    </A.Root>
  );
}

export function AccordionItem({ value, title, meta, children }: { value: string; title: React.ReactNode; meta?: React.ReactNode; children: React.ReactNode }) {
  return (
    <A.Item value={value}>
      <A.Header>
        <A.Trigger className="group flex w-full items-center gap-2 px-5 py-3 text-left hover:bg-panel-2 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-signal">
          <span className="text-[15px] font-medium">{title}</span>
          {meta && <span className="rounded-[5px] bg-panel-2 px-1.5 font-mono text-[13px] text-muted ring-1 ring-line">{meta}</span>}
          <ChevronDown size={15} className="ml-auto text-muted transition-transform group-data-[state=open]:rotate-180 motion-reduce:transition-none" aria-hidden />
        </A.Trigger>
      </A.Header>
      <A.Content className="anim-acc"><div className="pb-3">{children}</div></A.Content>
    </A.Item>
  );
}
