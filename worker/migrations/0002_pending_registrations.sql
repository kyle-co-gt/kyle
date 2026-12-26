CREATE TABLE IF NOT EXISTS pending_registrations (
  firebase_uid TEXT PRIMARY KEY NOT NULL,
  modality TEXT NOT NULL CHECK (modality IN ('POD','MAY','DRP')),
  personal_json TEXT NOT NULL,
  commercial_json TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_expires ON pending_registrations(expires_at);
