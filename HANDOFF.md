# שליש שני שליש: מסמך מסירה

Site for a group of 9 friends who share three shirts. Each garment can be worn by at most N people per day (default 3, "a third of nine").
Hebrew, right to left. Live at https://yed-sch.github.io/shlish-sheni-shlish/

## How it is built

- **Frontend:** one static file, `index.html` (plain HTML, CSS and JavaScript, no build step). Hosted on GitHub Pages from the `main` branch.
- **Backend:** Supabase project `erncawvtrfgwzzheqgwp` (URL `https://erncawvtrfgwzzheqgwp.supabase.co`). The page talks to it with `@supabase/supabase-js` and the **publishable key that is already in `index.html`**. No other key is needed.
- **Database structure:** see `supabase/schema.sql` (reference snapshot, not a script to run on the live project).

## Rules (all enforced in the database, not only in the page)

- Members: no limit. Per-garment daily capacity is always one third of the members (floor, min 1), computed by shlish_third_cap(); garments.cap is legacy and ignored. Added and removed only by the admin.
- Garments: 1 to 8, each with a daily capacity (1 to 9) and an optional per-person quota (1 to 31 times per week or per month; the week starts on Sunday).
- A person wears one garment per day. Signing up to another garment on the same day moves them.
- Nobody can sign up for a past day. Anyone can sign up or cancel for themselves.
- Admin (password-protected): manage members and garments, assign or remove people on any day. Admin assignments bypass the personal quota.

## Admin password

Stored only as a bcrypt hash in `shlish_admin`. It is not in this repo and is not needed to continue development.
All admin actions go through `shlish_admin_*` functions, which check the password on the server and return `'ok'` or an error code.

## Things learned the hard way

- Supabase's API rejects `DELETE` without a `WHERE` clause. Every delete in the SQL functions has one, even a trivial one.
- Test through the real API (supabase-js), not only in the SQL editor; the SQL editor does not enforce the same restrictions.

## Working on it safely

- Use only the project URL, the publishable key and this repo. You do not need access to the owner's Supabase account.
- Do not ask for the `service_role` key or the database password. Schema changes: write them as a SQL file in `supabase/` and ask the owner to run it.
- Do not put secrets in this repo (it is public).

## Ideas not built yet

- Statistics page: how many times each person wore each garment.
- Letting only the admin cancel other people's sign-ups (today anyone can delete any sign-up through the API).
