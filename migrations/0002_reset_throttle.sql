-- Rate limiting for /forgot-password.
-- One row per throttled key ("email:<address>" or "ip:<sha256>"), fixed window.

CREATE TABLE IF NOT EXISTS `reset_throttle` (
  `key` text PRIMARY KEY,
  `window_start` integer NOT NULL,
  `count` integer NOT NULL
);
