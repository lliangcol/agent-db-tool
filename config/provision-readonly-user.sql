-- agent-db-tool 最小权限只读账号建号脚本模板
-- 请按实际业务库名 <app_db> 与客户端来源网段 <client_host> 替换后由 DBA 审批执行

-- ==========================================
-- 1. MariaDB 10.x / 11.x 推荐建号脚本
-- ==========================================
CREATE USER IF NOT EXISTS 'agent_ro'@'<client_host>' IDENTIFIED BY '<STRONG_RANDOM_PASSWORD>';
GRANT SELECT, SHOW VIEW ON `<app_db>`.* TO 'agent_ro'@'<client_host>';
FLUSH PRIVILEGES;

-- ==========================================
-- 2. MySQL 8.0+ 推荐建号脚本（可选开启只读角色）
-- ==========================================
CREATE USER IF NOT EXISTS 'agent_ro'@'<client_host>' IDENTIFIED BY '<STRONG_RANDOM_PASSWORD>';
GRANT SELECT, SHOW VIEW ON `<app_db>`.* TO 'agent_ro'@'<client_host>';
FLUSH PRIVILEGES;

-- 安全自检：确认无 FILE / SUPER / WITH GRANT OPTION / ALL PRIVILEGES ON *.*
SHOW GRANTS FOR 'agent_ro'@'<client_host>';
