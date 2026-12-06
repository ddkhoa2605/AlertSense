"""B1.7 — Nguồn alert (đặc tả MVP 6.1): một interface AlertSource, nhiều bản cài đặt.

- src.sources.alert_source: AlertSource (interface), ListSource (trong bộ nhớ, cho test / mock), SequentialSource.
- src.sources.replay: ReplaySource, replay_split — phát lại AIT-ADS đã chuẩn hoá.
- src.sources.wazuh: WazuhIndexerSource (Wazuh Indexer, search_after, follow), WazuhFileSource (alerts.json) — 6.7.

Gói này cố ý không import sẵn replay, để `python -m src.sources.replay` chạy không cảnh báo.
"""
