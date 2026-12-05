-- Marks accounts whose password the server generated and wrote to its log.

ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
