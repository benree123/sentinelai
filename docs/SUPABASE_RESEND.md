# Supabase database + Resend email

This guide moves the live demo's database from Neon to Supabase PostgreSQL and
turns on email (verification, password reset, invitations) through Resend.
SentinelAI keeps its own sign-in, sessions and roles; Supabase is used only as
the PostgreSQL database.

Paste secrets only into Render's **Environment** page. Never commit them or
share them in chat or screenshots.

## 1. Create the Supabase database

1. Create a project at supabase.com. Pick the region closest to your Render
   service (Render's region is shown on the service's settings page).
2. Save the database password somewhere safe. If you choose your own, use only
   letters and digits, because characters such as `@`, `:`, `/` or `%` break
   connection URLs unless they are URL-encoded.
3. Open the project, click **Connect**, and choose **Session pooler**. Copy the
   connection string. It looks like:

   ```
   postgresql://postgres.<project-ref>:<password>@aws-0-<region>.pooler.supabase.com:5432/postgres
   ```

   Use the **Session pooler** (port 5432). Render connects over IPv4, and
   Supabase's direct connection (`db.<project-ref>.supabase.co`) is IPv6-only
   unless you buy the IPv4 add-on. The session pooler is IPv4 on every plan and
   behaves like a normal connection.

You can paste the string exactly as copied: SentinelAI converts `postgresql://`
to its psycopg driver and adds `sslmode=require` for Supabase hosts. If you
ever use the **Transaction pooler** (port 6543), SentinelAI detects the port,
turns off prepared statements and lets the pooler manage connections.

SentinelAI creates its tables on first start. To keep your existing Neon
records, export with `pg_dump --data-only` from Neon and load with `psql` into
Supabase after the first start; for a fictional demo, starting fresh is fine.

## 2. Set up Resend

1. Create an account at resend.com and add your domain under **Domains**.
   Add the DNS records Resend shows (SPF and DKIM) at your DNS provider and wait
   until the domain shows **Verified**. Without a verified domain, Resend only
   delivers to your own account's address.
2. Under **API Keys**, create a key with **Sending access**. It starts with
   `re_`.

## 3. Configure Render

On the Render service, open **Environment** and set:

| Variable | Value |
| --- | --- |
| `DATABASE_URL` | The Supabase session-pooler string from step 1 |
| `RESEND_API_KEY` | The `re_…` key from step 2 |
| `MAIL_FROM` | `SentinelAI <alerts@your-verified-domain>` |
| `SENTINEL_PUBLIC_URL` | `https://sentinelai-demo.onrender.com` (no trailing slash needed) |
| `SENTINEL_SIGNUP_ROLE` | `analyst` (default) lets new accounts work incidents; `viewer` makes them read-only |
| `REQUIRE_EMAIL_VERIFICATION` | `true` once email works, so new accounts confirm their address |

Save; Render redeploys. The first start on an empty Supabase database seeds the
admin, manager, analyst and viewer accounts with `SENTINEL_BOOTSTRAP_PASSWORD`.

SMTP still works instead of Resend: leave `RESEND_API_KEY` unset and set
`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD` and `SMTP_FROM`.
If both are set, Resend is used.

## 4. Check it

1. Open `/api/health` and confirm `"database":"postgresql"`.
2. In Supabase, open **Table Editor** and confirm tables such as `users` and
   `incidents` exist.
3. On the sign-in page choose **Forgot password** for an account with a real
   inbox. The page answers immediately; the email arrives within a few seconds.
   In Resend, **Emails** shows each message's delivery status.
4. Create an account; with `REQUIRE_EMAIL_VERIFICATION=true` the verification
   email should arrive and its link should activate the account.

## How delivery works

Emails are queued only after the database change that created their link has
been saved, then sent by a background worker so pages never wait on email.
Temporary failures (network errors, rate limits, provider outages) are retried
three times over about ten seconds; permanent ones (a wrong API key or an
unverified domain) are not retried. Each attempt is logged as `mail.sent` or
`mail.failed` in Render's logs, without addresses or links. Resend receives an
idempotency key, so a retried message is not delivered twice.
