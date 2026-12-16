-- Ditto schema. Facts only: what is on main, what is live, what each commit contains,
-- and what OSV says about each package version.

CREATE TABLE apps (
  name        TEXT PRIMARY KEY,
  repo        TEXT NOT NULL,
  platform    TEXT NOT NULL CHECK (platform IN ('pages', 'workers')),
  cf_name     TEXT NOT NULL,
  lockfile    TEXT NOT NULL,
  ecosystem   TEXT NOT NULL,
  url         TEXT,
  main_sha    TEXT,
  main_seen_at TEXT
);

-- Every commit Ditto has looked at, from main or from a live deployment.
CREATE TABLE commits (
  app          TEXT NOT NULL,
  sha          TEXT NOT NULL,
  message      TEXT,
  committed_at TEXT,
  -- GitHub compare of this commit against main: identical | behind | ahead | diverged | unknown
  main_status  TEXT NOT NULL DEFAULT 'unknown',
  behind_by    INTEGER,
  parsed       INTEGER NOT NULL DEFAULT 0,
  parse_error  TEXT,
  seen_at      TEXT NOT NULL,
  PRIMARY KEY (app, sha)
);

-- Packages in a commit's lockfile. scope = required (ships) | dev (build/test only).
CREATE TABLE components (
  app       TEXT NOT NULL,
  sha       TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  name      TEXT NOT NULL,
  version   TEXT NOT NULL,
  purl      TEXT NOT NULL,
  scope     TEXT NOT NULL CHECK (scope IN ('required', 'dev')),
  PRIMARY KEY (app, sha, name, version)
);
CREATE INDEX components_pkg ON components (ecosystem, name, version);

-- What is serving traffic right now, replaced on every sync.
CREATE TABLE live (
  app         TEXT NOT NULL,
  version_id  TEXT NOT NULL,
  sha         TEXT,             -- NULL = unknown origin (no commit tag)
  traffic_pct INTEGER NOT NULL,
  deployed_at TEXT,
  source      TEXT,
  message     TEXT,
  PRIMARY KEY (app, version_id)
);

-- Every deployment Ditto has ever seen, so rollbacks show up as history.
CREATE TABLE deploy_history (
  app           TEXT NOT NULL,
  deployment_id TEXT NOT NULL,
  versions_json TEXT NOT NULL,
  deployed_at   TEXT,
  first_seen_at TEXT NOT NULL,
  PRIMARY KEY (app, deployment_id)
);

-- OSV results per package version (from /v1/querybatch).
CREATE TABLE package_checks (
  ecosystem  TEXT NOT NULL,
  name       TEXT NOT NULL,
  version    TEXT NOT NULL,
  checked_at TEXT NOT NULL,
  PRIMARY KEY (ecosystem, name, version)
);
CREATE TABLE package_vulns (
  ecosystem TEXT NOT NULL,
  name      TEXT NOT NULL,
  version   TEXT NOT NULL,
  vuln_id   TEXT NOT NULL,
  PRIMARY KEY (ecosystem, name, version, vuln_id)
);

-- OSV advisory details (from /v1/vulns/{id}), trimmed.
CREATE TABLE advisories (
  id          TEXT PRIMARY KEY,
  aliases     TEXT NOT NULL,      -- JSON array
  summary     TEXT,
  severity    TEXT,
  published   TEXT,
  modified    TEXT,
  affected    TEXT NOT NULL,      -- JSON: [{ecosystem, name, fixed: [..]}]
  fetched_at  TEXT NOT NULL
);

CREATE TABLE sync_runs (
  id          TEXT PRIMARY KEY,
  trigger     TEXT NOT NULL,
  started_at  TEXT NOT NULL,
  finished_at TEXT,
  status      TEXT NOT NULL,
  summary     TEXT
);
