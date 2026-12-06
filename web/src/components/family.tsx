"use client";

// Giải thích family cho người mới khi rê chuột: cụm thuộc loại gì và agent kết luận được tới đâu. Câu chữ tóm từ `description`
// và phần đầu của policies/<family>.yaml: policy đổi (thêm dòng TP / dòng đóng) thì sửa cả đây.

import { Tip } from "@/components/overlay";

export const FAMILY_INFO: Record<string, { what: string; outcome: string }> = {
  web_scan: {
    what: "Một nguồn quét ứng dụng web (nmap, wpscan, dirb) vào một host.",
    outcome: "Có thể ra tấn công (TP); riêng rule 31101 được gợi ý đóng khi không có dò tìm hay hoạt động tiếp theo.",
  },
  tls_noise: {
    what: "Cụm Suricata chỉ gồm lỗi bắt tay TLS: ứng viên nhiễu nền.",
    outcome: "Không bao giờ ra TP. Chỉ gợi ý đóng khi đủ mọi điều kiện của bảng luật.",
  },
  infra_noise: {
    what: "Cụm Suricata chỉ gồm alert cập nhật gói APT (có thể kèm lỗi TLS): ứng viên nhiễu hạ tầng.",
    outcome: "Chỉ gợi ý đóng khi mọi alert APT tới kho chính thức đã duyệt.",
  },
  suricata_mixed: {
    what: "Cụm Suricata gồm nhiều chữ ký đã biết: lỗi TLS, tên miền lạ, APT, bất thường giao thức.",
    outcome: "Không bao giờ ra TP. Chỉ gợi ý đóng khi mọi alert DNS / APT được allowlist giải thích.",
  },
  recon_scan: {
    what: "Quét dịch vụ SSH (rule 5706).",
    outcome: "Ra TP LOW khi cùng nguồn còn quét / tấn công web trong ±60 phút. Không bao giờ gợi ý đóng.",
  },
  privilege_escalation: {
    what: "Một tài khoản đổi sang tài khoản khác (su, sudo) hoặc mở phiên PAM trên một host.",
    outcome: "Có thể ra TP. Không có dòng đóng: luôn cần người xem.",
  },
};

const OUT_OF_FAMILY = "Rule chưa có bảng luật. Agent hỏi theo template của rule, Classifier cho verdict tham khảo; không bao giờ gợi ý đóng.";

/** Tên family kèm tooltip giải thích; `children` là phần hiển thị (Tag, chữ thường…). */
export function FamilyTip({ family, children }: { family: string | null; children: React.ReactNode }) {
  const info = family ? FAMILY_INFO[family] : null;
  const label = family ? (
    info ? (
      <>
        <span className="block">{info.what}</span>
        <span className="mt-1 block opacity-80">{info.outcome}</span>
      </>
    ) : (
      `Family ${family}`
    )
  ) : (
    OUT_OF_FAMILY
  );
  return (
    <Tip label={label}>
      <span className="cursor-help">{children}</span>
    </Tip>
  );
}
