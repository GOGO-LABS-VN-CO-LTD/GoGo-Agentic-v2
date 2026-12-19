ALTER TABLE v2.outbox DROP CONSTRAINT outbox_delivery_channel_check;
ALTER TABLE v2.outbox ADD CHECK (
  delivery_channel IN ('events','reasoning-notice','workflow-notice','owner-review','telegram-terminal')
);
ALTER TABLE v2.outbox ADD COLUMN telegram_receipt jsonb,
  ADD CHECK (
    (delivery_channel = 'telegram-terminal' AND delivered_at IS NOT NULL) = (telegram_receipt IS NOT NULL)
  );
GRANT UPDATE (telegram_receipt) ON v2.outbox TO v2_app;
