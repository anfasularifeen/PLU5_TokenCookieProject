# PLU5_TokenCookieProject_YourName

Simple task management API demonstrating JWT authentication stored in HTTP-only cookies, using in-memory storage.

## Features
- Register / Login / Logout with JWT in HTTP-only cookie
- Token validation middleware
- User-specific tasks (list/create/delete)
- Admin-only endpoints for listing users and all tasks
- In-memory data (no DB)
- Passwords hashed with bcrypt

## Seeded accounts (for testing)
- Admin:
  - email: `admin@test.com`
  - password: `AdminPass123!`
- Regular user:
  - email: `user@test.com`
  - password: `UserPass123!`

## Quick start

1. Copy `.env.example` to `.env` and set `JWT_SECRET`.
2. Install deps:

```bash
npm install
