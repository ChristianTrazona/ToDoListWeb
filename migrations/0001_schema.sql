-- To Do List app schema (converted from the phpMyAdmin dump `todo_app.sql`)
-- Target: Freebuff Sites built-in database (Cloudflare D1 / SQLite)

CREATE TABLE IF NOT EXISTS `users` (
  `id` integer PRIMARY KEY AUTOINCREMENT,
  `full_name` text,
  `email` text UNIQUE,
  `password` text,
  `role` text DEFAULT 'user',
  `account_status` text DEFAULT 'active',
  `reset_token` text,
  `reset_expires` text
);

CREATE TABLE IF NOT EXISTS `tasks` (
  `id` integer PRIMARY KEY AUTOINCREMENT,
  `user_id` integer,
  `title` text,
  `deadline` text,
  `status` text DEFAULT 'pending',
  FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS `tasks_user_id` ON `tasks` (`user_id`);

-- HTTP sessions (replaces PHP session files)
CREATE TABLE IF NOT EXISTS `sessions` (
  `id` text PRIMARY KEY,
  `user_id` integer NOT NULL,
  `created_at` text NOT NULL,
  FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS `sessions_user_id` ON `sessions` (`user_id`);

-- --------------------------------------------------------
-- Sample data from the original dump
-- --------------------------------------------------------

INSERT OR IGNORE INTO `users` (`id`, `full_name`, `email`, `password`, `role`, `account_status`) VALUES
(1, 'System Admin', 'admin@todo.local', '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'admin', 'active'),
(2, 'Christian Jay Trazona', 'christianjaytrazona123@gmail.com', '$2y$10$YR2HSb0Uc9yS/Bas7T8UsevFqgBmwsdiSC643AWC993g90a9EYxVW', 'user', 'active');

INSERT OR IGNORE INTO `tasks` (`id`, `user_id`, `title`, `deadline`, `status`) VALUES
(1, 2, 'test 2', '2026-11-28', 'pending');
