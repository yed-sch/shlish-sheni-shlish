-- Reference snapshot of the database behind "שליש שני שליש" (Supabase project erncawvtrfgwzzheqgwp).
-- It is the end result of the migrations applied so far. Do not run it against the live project as is;
-- use it to understand the structure, or to recreate the project from scratch in a new, empty one.
-- Secrets (admin password, service_role key, DB password) are NOT part of this repo.

create extension if not exists pgcrypto with schema extensions;

-- ---------- tables ----------
create table public.shlish_members (
  name text primary key check (char_length(name) between 2 and 20),
  ts bigint not null default (extract(epoch from now())*1000)::bigint
);

create table public.shlish_garments (
  id text primary key,
  name text not null unique check (char_length(name) between 2 and 30),
  cap int not null default 3 check (cap between 1 and 9),          -- max people per garment per day
  color_idx int not null default 0 check (color_idx between 0 and 7),
  sort int not null default 0,
  quota int check (quota between 1 and 31),                         -- max times per person per period (null = no limit)
  quota_period text not null default 'week' check (quota_period in ('week','month'))  -- week starts on Sunday
);

create table public.shlish_signups (
  day date not null,
  garment text not null references public.shlish_garments(id) on delete cascade on update cascade,
  name text not null references public.shlish_members(name) on delete cascade on update cascade,
  ts bigint not null default (extract(epoch from now())*1000)::bigint,
  primary key (day, garment, name)
);
create index shlish_signups_day_idx on public.shlish_signups(day);

-- single-row table holding the bcrypt hash of the admin password; no policies = unreachable for anon
create table public.shlish_admin (
  id int primary key default 1 check (id = 1),
  pass_hash text not null
);
-- failed admin login attempts (10 within 10 minutes locks the login)
create table public.shlish_attempts (ts timestamptz not null default now());

insert into public.shlish_garments(id, name, cap, color_idx, sort) values
  ('fleece','פליז של הגדוד',3,0,1),
  ('lathak','חולצה של הלתק',3,1,2),
  ('yeshiva','חולצה של הישיבה',3,2,3);

-- ---------- triggers ----------
create or replace function public.shlish_check_member() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  perform pg_advisory_xact_lock(hashtext('shlish_members'));
  if (select count(*) from public.shlish_members) >= 40 then
    raise exception 'members_full' using errcode = 'P0001';
  end if;
  return new;
end $$;
create trigger shlish_members_cap before insert on public.shlish_members
for each row execute function public.shlish_check_member();

-- Enforces: no past days, per-garment daily capacity, per-person quota (skipped for admin assignments),
-- and one garment per person per day (signing up to another garment moves the person).
create or replace function public.shlish_check_signup() returns trigger
language plpgsql security definer set search_path = public as $$
declare c int; q int; per text; ps date; pe date;
begin
  perform pg_advisory_xact_lock(hashtext(new.day::text || new.garment));
  if new.day < (now() at time zone 'Asia/Jerusalem')::date then
    raise exception 'day_past' using errcode = 'P0001';
  end if;
  select cap, quota, quota_period into c, q, per from public.shlish_garments where id = new.garment;
  if c is null then raise exception 'bad_garment' using errcode = 'P0001'; end if;
  if (select count(*) from public.shlish_signups where day = new.day and garment = new.garment) >= c then
    raise exception 'garment_full' using errcode = 'P0001';
  end if;
  if q is not null and coalesce(current_setting('shlish.admin', true), '') <> '1' then
    if per = 'week' then
      ps := new.day - extract(dow from new.day)::int; pe := ps + 6;
    else
      ps := date_trunc('month', new.day)::date; pe := (ps + interval '1 month')::date - 1;
    end if;
    if (select count(*) from public.shlish_signups
        where name = new.name and garment = new.garment and day between ps and pe and day <> new.day) >= q then
      raise exception 'quota_reached' using errcode = 'P0001';
    end if;
  end if;
  delete from public.shlish_signups where day = new.day and name = new.name and garment <> new.garment;
  return new;
end $$;
create trigger shlish_signups_cap before insert on public.shlish_signups
for each row execute function public.shlish_check_signup();

-- ---------- row level security ----------
alter table public.shlish_members enable row level security;
alter table public.shlish_garments enable row level security;
alter table public.shlish_signups enable row level security;
alter table public.shlish_admin enable row level security;
alter table public.shlish_attempts enable row level security;

create policy shlish_members_read on public.shlish_members for select to anon using (true);   -- members are changed only via admin RPCs
create policy shlish_garments_read on public.shlish_garments for select to anon using (true); -- garments are changed only via admin RPCs
create policy shlish_signups_read on public.shlish_signups for select to anon using (true);
create policy shlish_signups_add on public.shlish_signups for insert to anon with check (true);  -- self-service sign-up
create policy shlish_signups_del on public.shlish_signups for delete to anon using (true);       -- self-service cancel

-- ---------- admin helpers (RPC). Every admin function returns text: 'ok' or an error code. ----------
-- NOTE: PostgREST rejects DELETE without WHERE, so every delete here has a WHERE clause.
create or replace function public.shlish_check(p_pass text) returns text
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not exists (select 1 from public.shlish_admin) then return 'not_set'; end if;
  if (select count(*) from public.shlish_attempts where ts > now() - interval '10 minutes') >= 10 then return 'locked'; end if;
  if p_pass is null or not exists (select 1 from public.shlish_admin where pass_hash = crypt(p_pass, pass_hash)) then
    insert into public.shlish_attempts default values;
    perform pg_sleep(1);
    return 'bad_password';
  end if;
  delete from public.shlish_attempts where ts is not null;
  return 'ok';
end $$;
revoke all on function public.shlish_check(text) from public, anon, authenticated;

create or replace function public.shlish_admin_status() returns boolean
language sql security definer set search_path = public as $$ select exists (select 1 from public.shlish_admin) $$;

create or replace function public.shlish_admin_setup(p_pass text) returns text
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform pg_advisory_xact_lock(hashtext('shlish_admin_setup'));
  if exists (select 1 from public.shlish_admin) then return 'already_set'; end if;
  if p_pass is null or char_length(p_pass) < 6 then return 'too_short'; end if;
  insert into public.shlish_admin(id, pass_hash) values (1, crypt(p_pass, gen_salt('bf')));
  return 'ok';
end $$;

create or replace function public.shlish_admin_login(p_pass text) returns text
language plpgsql security definer set search_path = public as $$
begin return public.shlish_check(p_pass); end $$;

create or replace function public.shlish_admin_change(p_old text, p_new text) returns text
language plpgsql security definer set search_path = public, extensions as $$
declare r text;
begin
  r := public.shlish_check(p_old);
  if r <> 'ok' then return r; end if;
  if p_new is null or char_length(p_new) < 6 then return 'too_short'; end if;
  update public.shlish_admin set pass_hash = crypt(p_new, gen_salt('bf')) where id = 1;
  return 'ok';
end $$;

create or replace function public.shlish_admin_add(p_pass text, p_name text) returns text
language plpgsql security definer set search_path = public as $$
declare r text; n text;
begin
  r := public.shlish_check(p_pass);
  if r <> 'ok' then return r; end if;
  n := btrim(regexp_replace(coalesce(p_name,''), '\s+', ' ', 'g'));
  if char_length(n) < 2 or char_length(n) > 20 then return 'bad_name'; end if;
  if exists (select 1 from public.shlish_members where name = n) then return 'ok'; end if;
  if (select count(*) from public.shlish_members) >= 40 then return 'members_full'; end if;
  insert into public.shlish_members(name) values (n);
  return 'ok';
end $$;

create or replace function public.shlish_admin_remove(p_pass text, p_name text) returns text
language plpgsql security definer set search_path = public as $$
declare r text;
begin
  r := public.shlish_check(p_pass);
  if r <> 'ok' then return r; end if;
  delete from public.shlish_members where name = p_name;
  return 'ok';
end $$;

create or replace function public.shlish_admin_garment_add(p_pass text, p_name text, p_cap int, p_quota int, p_period text) returns text
language plpgsql security definer set search_path = public as $$
declare r text; n text; ci int; nid text;
begin
  r := public.shlish_check(p_pass);
  if r <> 'ok' then return r; end if;
  n := btrim(regexp_replace(coalesce(p_name,''), '\s+', ' ', 'g'));
  if char_length(n) < 2 or char_length(n) > 30 then return 'bad_name'; end if;
  if p_cap is null or p_cap < 1 or p_cap > 9 then return 'bad_cap'; end if;
  if p_quota is not null and (p_quota < 1 or p_quota > 31) then return 'bad_quota'; end if;
  if coalesce(p_period,'week') not in ('week','month') then return 'bad_quota'; end if;
  if (select count(*) from public.shlish_garments) >= 8 then return 'too_many_garments'; end if;
  if exists (select 1 from public.shlish_garments where name = n) then return 'name_exists'; end if;
  select coalesce(min(i), 0) into ci from generate_series(0,7) i where i not in (select color_idx from public.shlish_garments);
  nid := 'g' || substr(md5(random()::text || clock_timestamp()::text), 1, 8);
  insert into public.shlish_garments(id, name, cap, color_idx, sort, quota, quota_period)
    values (nid, n, p_cap, ci, coalesce((select max(sort) from public.shlish_garments),0)+1, p_quota, coalesce(p_period,'week'));
  return 'ok';
end $$;

create or replace function public.shlish_admin_garment_update(p_pass text, p_id text, p_name text, p_cap int, p_quota int, p_period text) returns text
language plpgsql security definer set search_path = public as $$
declare r text; n text; mx int;
begin
  r := public.shlish_check(p_pass);
  if r <> 'ok' then return r; end if;
  n := btrim(regexp_replace(coalesce(p_name,''), '\s+', ' ', 'g'));
  if char_length(n) < 2 or char_length(n) > 30 then return 'bad_name'; end if;
  if p_cap is null or p_cap < 1 or p_cap > 9 then return 'bad_cap'; end if;
  if p_quota is not null and (p_quota < 1 or p_quota > 31) then return 'bad_quota'; end if;
  if coalesce(p_period,'week') not in ('week','month') then return 'bad_quota'; end if;
  if exists (select 1 from public.shlish_garments where name = n and id <> p_id) then return 'name_exists'; end if;
  select coalesce(max(c),0) into mx from (select count(*) c from public.shlish_signups where garment = p_id group by day) t;
  if p_cap < mx then return 'cap_below_count'; end if;
  update public.shlish_garments set name = n, cap = p_cap, quota = p_quota, quota_period = coalesce(p_period,'week') where id = p_id;
  return 'ok';
end $$;

create or replace function public.shlish_admin_garment_remove(p_pass text, p_id text) returns text
language plpgsql security definer set search_path = public as $$
declare r text;
begin
  r := public.shlish_check(p_pass);
  if r <> 'ok' then return r; end if;
  if (select count(*) from public.shlish_garments) <= 1 then return 'last_garment'; end if;
  delete from public.shlish_garments where id = p_id;
  return 'ok';
end $$;

-- Admin assignment bypasses the per-person quota (not the capacity or the past-day rule).
create or replace function public.shlish_admin_assign(p_pass text, p_day date, p_garment text, p_name text) returns text
language plpgsql security definer set search_path = public as $$
declare r text;
begin
  r := public.shlish_check(p_pass);
  if r <> 'ok' then return r; end if;
  if not exists (select 1 from public.shlish_members where name = p_name) then return 'no_such_member'; end if;
  perform set_config('shlish.admin', '1', true);
  begin
    insert into public.shlish_signups(day, garment, name) values (p_day, p_garment, p_name);
  exception when others then
    if sqlerrm in ('garment_full','day_past','bad_garment') then return sqlerrm; end if;
    if sqlstate = '23505' then return 'ok'; end if;
    return 'error';
  end;
  return 'ok';
end $$;

create or replace function public.shlish_admin_unassign(p_pass text, p_day date, p_garment text, p_name text) returns text
language plpgsql security definer set search_path = public as $$
declare r text;
begin
  r := public.shlish_check(p_pass);
  if r <> 'ok' then return r; end if;
  delete from public.shlish_signups where day = p_day and garment = p_garment and name = p_name;
  return 'ok';
end $$;

grant execute on function public.shlish_admin_status() to anon;
grant execute on function public.shlish_admin_setup(text) to anon;
grant execute on function public.shlish_admin_login(text) to anon;
grant execute on function public.shlish_admin_change(text,text) to anon;
grant execute on function public.shlish_admin_add(text,text) to anon;
grant execute on function public.shlish_admin_remove(text,text) to anon;
grant execute on function public.shlish_admin_garment_add(text,text,int,int,text) to anon;
grant execute on function public.shlish_admin_garment_update(text,text,text,int,int,text) to anon;
grant execute on function public.shlish_admin_garment_remove(text,text) to anon;
grant execute on function public.shlish_admin_assign(text,date,text,text) to anon;
grant execute on function public.shlish_admin_unassign(text,date,text,text) to anon;

-- realtime updates for the site
alter publication supabase_realtime add table public.shlish_members, public.shlish_signups, public.shlish_garments;

-- 2026-12-17: member limit removed; garment capacity = floor(members/3), min 1.
-- See shlish_third_cap() and shlish_check_signup() on the live DB (trigger shlish_members_cap dropped,
-- shlish_admin_add has no limit, garments.cap is legacy/ignored). The earlier ">= 40" checks above are obsolete.

-- 2026-12-17: groups. Tables shlish_groups, shlish_group_members; shlish_garments.group_id (null = everyone).
-- Garment capacity = floor(group size / 3) (or all members if no group), min 1: shlish_third_cap(garment_id).
-- Signup trigger raises not_in_group for non-members. Admin RPCs: shlish_admin_group_add/remove/set, shlish_admin_garment_group.
-- shlish_admin_group_rename(p_pass,p_id,p_name) added 2026-12-17
