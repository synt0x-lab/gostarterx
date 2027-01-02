-- A note or a notebook belongs either to one user or to a team. The database makes sure that it is exactly one of them.

CREATE TABLE teams (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name        VARCHAR(100) NOT NULL
);
GRANT SELECT, INSERT, DELETE ON teams TO 'app'@'%';

-- Each member has a number of its own, so that an address names one object and not a team and a user.
CREATE TABLE members (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  team_id     BIGINT UNSIGNED NOT NULL,
  user_id     BIGINT UNSIGNED NOT NULL,
  role        ENUM('member', 'manager') NOT NULL,
  UNIQUE (team_id, user_id),
  FOREIGN KEY (team_id) REFERENCES teams (id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);
GRANT SELECT, INSERT, UPDATE, DELETE ON members TO 'app'@'%';

-- An invitation is for an address, and nothing says whether there is an account for it.
CREATE TABLE invitations (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  team_id     BIGINT UNSIGNED NOT NULL,
  email       VARCHAR(254) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  expires_at  DATETIME(6) NOT NULL,
  UNIQUE (team_id, email),
  INDEX (email),
  INDEX (expires_at),
  FOREIGN KEY (team_id) REFERENCES teams (id) ON DELETE CASCADE
);
GRANT SELECT, INSERT, DELETE ON invitations TO 'app'@'%';

ALTER TABLE notebooks
  MODIFY owner_id BIGINT UNSIGNED NULL,
  ADD team_id BIGINT UNSIGNED NULL,
  ADD UNIQUE (team_id, name),
  ADD FOREIGN KEY (team_id) REFERENCES teams (id) ON DELETE CASCADE,
  ADD CONSTRAINT notebook_has_one_owner CHECK ((owner_id IS NULL) <> (team_id IS NULL));

ALTER TABLE notes
  MODIFY owner_id BIGINT UNSIGNED NULL,
  ADD team_id BIGINT UNSIGNED NULL,
  ADD INDEX team_id (team_id), -- the list of notes names it
  ADD FOREIGN KEY (team_id) REFERENCES teams (id) ON DELETE CASCADE,
  ADD CONSTRAINT note_has_one_owner CHECK ((owner_id IS NULL) <> (team_id IS NULL));
