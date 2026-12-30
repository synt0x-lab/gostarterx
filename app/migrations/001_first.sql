-- The account "app" of the running application gets only the rights that it needs, table by table.
-- Every new table needs a GRANT too.

CREATE TABLE users (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  -- Compared byte by byte: otherwise "ánna@..." could count as "anna@...".
  email       VARCHAR(254) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
  name        VARCHAR(100) NOT NULL,
  role        ENUM('user', 'admin') NOT NULL DEFAULT 'user',
  password    VARCHAR(200) NOT NULL, -- a hash, or empty until somebody has chosen a password
  disabled    BOOLEAN NOT NULL DEFAULT FALSE,
  created_at  DATETIME(6) NOT NULL
);
GRANT SELECT, INSERT, UPDATE ON users TO 'app'@'%';

CREATE TABLE sessions (
  token_hash  BINARY(32) PRIMARY KEY,
  user_id     BIGINT UNSIGNED NOT NULL,
  expires_at  DATETIME(6) NOT NULL,
  INDEX (expires_at),
  FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
GRANT SELECT, INSERT, DELETE ON sessions TO 'app'@'%';

-- Links in e-mails. Whoever has one may choose the password of the account with this address.
CREATE TABLE mail_links (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  email       VARCHAR(254) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  code_hash   BINARY(32) NOT NULL,
  expires_at  DATETIME(6) NOT NULL,
  INDEX (email),
  INDEX (expires_at)
);
GRANT SELECT, INSERT, DELETE ON mail_links TO 'app'@'%';

-- With an API token, a program can read, and perhaps write, the notes of its owner.
CREATE TABLE tokens (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  owner_id    BIGINT UNSIGNED NOT NULL,
  name        VARCHAR(100) NOT NULL,
  may_write   BOOLEAN NOT NULL,
  token_hash  BINARY(32) NOT NULL UNIQUE,
  expires_at  DATETIME(6) NOT NULL,
  INDEX (expires_at),
  FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE CASCADE
);
GRANT SELECT, INSERT, DELETE ON tokens TO 'app'@'%';

CREATE TABLE notebooks (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  owner_id    BIGINT UNSIGNED NOT NULL,
  name        VARCHAR(100) NOT NULL,
  UNIQUE (owner_id, name),
  FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE CASCADE
);
GRANT SELECT, INSERT ON notebooks TO 'app'@'%';

CREATE TABLE notes (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  owner_id    BIGINT UNSIGNED NOT NULL,
  notebook_id BIGINT UNSIGNED NULL,
  title       VARCHAR(200) NOT NULL,
  text        TEXT NOT NULL,
  share_hash  BINARY(32) NULL, -- of the code in the link with which everybody can read the note
  FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE CASCADE,
  FOREIGN KEY (notebook_id) REFERENCES notebooks (id) ON DELETE SET NULL
);
GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO 'app'@'%';

-- Who did what. The application can add rows, and never read, change or delete one.
CREATE TABLE audit_log (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  at          DATETIME(6) NOT NULL,
  user_id     BIGINT UNSIGNED NULL,
  ip          VARCHAR(45) NOT NULL,
  action      VARCHAR(50) NOT NULL,
  about       VARCHAR(254) NOT NULL
);
GRANT INSERT ON audit_log TO 'app'@'%';
