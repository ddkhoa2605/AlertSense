import { Section } from "@/components/ui";

/** Trong trang: card Section có tiêu đề. bare = nằm trong accordion của sheet: không khung, tiêu đề do accordion lo. */
export function Frame({ bare, title, aside, children }: { bare?: boolean; title: string; aside?: React.ReactNode; children: React.ReactNode }) {
  if (bare) return <div>{children}</div>;
  return (
    <Section title={title} aside={aside}>
      {children}
    </Section>
  );
}
