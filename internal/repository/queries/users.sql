-- name: CreateUser :exec
INSERT INTO users (
    id, email, password_hash, email_verified, created_at, updated_at
) VALUES (
             ?, ?, ?, ?, ?, ?
         );

-- name: GetUserByEmail :one
SELECT * FROM users WHERE email = ? LIMIT 1;

-- name: GetUserByID :one
SELECT * FROM users WHERE id = ? LIMIT 1;

-- name: MarkEmailVerified :exec
UPDATE users
SET email_verified = ?, updated_at = ?
WHERE id = ?;

-- name: UpdatePassword :exec
UPDATE users
SET password_hash = ?, updated_at = ?
WHERE id = ?;

-- name: UpdateLastLogin :exec
UPDATE users
SET last_login_at = ?,
    last_login_ip = ?,
    last_login_country = ?,
    last_login_lat = ?,
    last_login_lon = ?,
    updated_at = ?
WHERE id = ?;