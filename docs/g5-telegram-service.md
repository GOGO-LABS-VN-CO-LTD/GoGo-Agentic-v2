# Telegram poll service trên Mac mini

## Cấu hình pilot

Config host của pilot vẫn theo bảng trường trong mục "Telegram host poll và handback V1" của
[g5-host-runbook.md](g5-host-runbook.md). Runbook đó là tài liệu Golden nên giữ nguyên; trường mới
của Telegram host ghi ở đây.

| Trường | Ý nghĩa |
|---|---|
| `publicationLedgerPath` | Đường dẫn tuyệt đối từ `dispatch.attempt.ledgerPath` của pilot để xác minh PR và head SHA (#572, `/goal-status`). |
