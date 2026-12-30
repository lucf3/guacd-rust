ALTER TABLE users ADD COLUMN can_manage_ui INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN can_manage_connections INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN can_manage_accounts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN can_manage_security INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN can_backup_own INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN can_backup_all INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN can_restore INTEGER NOT NULL DEFAULT 0;

UPDATE users
SET can_manage_ui = 1,
    can_manage_connections = 1,
    can_manage_accounts = 1,
    can_manage_security = 1,
    can_backup_own = 1,
    can_backup_all = 1,
    can_restore = 1
WHERE role = 'admin';

ALTER TABLE connections ADD COLUMN owner_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;
