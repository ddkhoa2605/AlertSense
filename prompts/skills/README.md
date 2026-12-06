# Skill cho model local (M7b)

Mỗi skill là một thư mục `prompts/skills/<tên>/` gồm `SKILL.md`, `examples.jsonl` (1–8 ví dụ, chỉ lấy từ dev) và
`meta.yaml` (`applies_to`, `slots` tùy chọn, `version`, `approved_by`). Chỉ Khoa viết nội dung. Skill chỉ được nạp khi
bật `--skills` hoặc `TRIAGE_SKILLS=on`; chưa có `approved_by` thì không nạp. Chi tiết và quy tắc:
`src/agents/triage/skills.py`, `docs/superpowers/plans/2026-11-21-team-goals-plan.md` (M7b).

Sau tag `eval-final` không sửa skill.
