CREATE TABLE users
(
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    email_verified INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_login_at TEXT,
    last_login_ip TEXT,
    last_login_country TEXT,
    last_login_lat REAL,
    last_login_lon REAL
);

CREATE INDEX idx_users_email ON users(email);