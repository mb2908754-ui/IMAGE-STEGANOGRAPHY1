CREATE DATABASE IF NOT EXISTS steganography_db
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE steganography_db;

CREATE TABLE IF NOT EXISTS activity_logs (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    action ENUM('ENCODE', 'DECODE') NOT NULL,
    filename VARCHAR(255) NOT NULL,
    file_type VARCHAR(100) NOT NULL,
    status ENUM('SUCCESS', 'FAILED') NOT NULL,
    created_at DATETIME NOT NULL,
    INDEX idx_activity_created_at (created_at),
    INDEX idx_activity_action (action)
);

-- Example query for recent activity:
-- SELECT id, action, filename, file_type, status, created_at
-- FROM activity_logs ORDER BY created_at DESC LIMIT 50;
