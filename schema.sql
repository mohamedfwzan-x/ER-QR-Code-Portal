-- ER Codes Portal : Supabase setup
-- Run this whole file once in Supabase > SQL Editor.
-- Safe to re-run: tables use IF NOT EXISTS and functions use CREATE OR REPLACE.

create extension if not exists pgcrypto with schema extensions;
create schema if not exists private;

-- ---------------------------------------------------------------------------
-- 1. Tables (all locked: the public key can NOT read or write them directly)
-- ---------------------------------------------------------------------------

-- Registration data. Import your 230 rows here (Table Editor > Import CSV).
-- CSV columns: id, name, route, dep_acc, category, mobile, national_id
-- The trigger below hashes national_id and erases the plain value on insert.
create table if not exists public.employees (
  id               text primary key,      -- the ID that is encoded in the QR code
  name             text not null,
  route            text,
  dep_acc          text,
  category         text,                  -- VIP / Honored Guest / ...
  mobile           text not null,         -- normalised to 01XXXXXXXXX
  national_id      text,                  -- input only, always set to NULL by the trigger
  national_id_hash text
);

create table if not exists public.activity_log (
  id            bigint generated always as identity primary key,
  type          text not null check (type in ('failed','success','download')),
  employee_id   text,
  name          text,
  mobile_entered text,
  nid_last4     text,
  created_at    timestamptz not null default now()
);
create index if not exists activity_log_type_time on public.activity_log (type, created_at desc);

create table if not exists public.claims (            -- short-lived proof that someone just passed the check
  token       uuid primary key default gen_random_uuid(),
  employee_id text not null,
  expires_at  timestamptz not null default now() + interval '30 minutes'
);

create table if not exists public.admin_sessions (
  token      uuid primary key default gen_random_uuid(),
  expires_at timestamptz not null default now() + interval '2 hours'
);

create table if not exists public.admin_attempts (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now()
);

create table if not exists private.config (key text primary key, value text not null);

alter table public.employees       enable row level security;
alter table public.activity_log    enable row level security;
alter table public.claims          enable row level security;
alter table public.admin_sessions  enable row level security;
alter table public.admin_attempts  enable row level security;
-- No policies on purpose: with RLS on and no policy, anon/authenticated get zero rows.
revoke all on public.employees, public.activity_log, public.claims,
              public.admin_sessions, public.admin_attempts from anon, authenticated;

-- ---------------------------------------------------------------------------
-- 2. Secrets: hashing pepper + admin password
-- ---------------------------------------------------------------------------
insert into private.config (key, value)
values ('pepper', encode(extensions.gen_random_bytes(16), 'hex'))
on conflict (key) do nothing;

-- Admin password. EDIT 'CHANGE-ME-NOW' to your own strong password BEFORE running this file.
insert into private.config (key, value)
values ('admin_hash', extensions.crypt('CHANGE-ME-NOW', extensions.gen_salt('bf')))
on conflict (key) do nothing;
-- To change it later:
--   update private.config set value = extensions.crypt('NewPassword', extensions.gen_salt('bf')) where key = 'admin_hash';

-- ---------------------------------------------------------------------------
-- 3. Helpers
-- ---------------------------------------------------------------------------
create or replace function private.norm_digits(t text) returns text
language sql immutable as $$
  select regexp_replace(
           translate(coalesce(t,''), '٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹', '01234567890123456789'),
           '\D', '', 'g')
$$;

-- IDs, national IDs and passports: digits + letters only, upper case (same as the page)
create or replace function private.norm_code(t text) returns text
language sql immutable as $$
  select upper(regexp_replace(
           translate(coalesce(t,''), '٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹', '01234567890123456789'),
           '[^0-9A-Za-z]', '', 'g'))
$$;

-- Mobile: digits only, drop 0020 / 20 country code, drop leading zeros (same as the page)
create or replace function private.norm_mobile(t text) returns text
language plpgsql immutable as $$
declare d text := private.norm_digits(t);
begin
  if d like '0020%' then d := substr(d, 5);
  elsif length(d) = 12 and d like '20%' then d := substr(d, 3);
  end if;
  return ltrim(d, '0');
end $$;

create or replace function private.hash_nid(nid text) returns text
language sql stable as $$
  select encode(
    extensions.digest(
      convert_to(private.norm_code(nid) || (select value from private.config where key = 'pepper'), 'utf8'),
      'sha256'),
    'hex')
$$;

create or replace function private.employees_prepare() returns trigger
language plpgsql as $$
begin
  new.id     := private.norm_code(new.id);
  new.mobile := private.norm_mobile(new.mobile);
  if private.norm_code(new.national_id) <> '' then
    new.national_id_hash := private.hash_nid(new.national_id);
  else
    new.national_id_hash := null;      -- no ID/passport on file: any value typed is accepted
  end if;
  new.national_id := null;           -- the plain national ID is never kept
  return new;
end $$;

drop trigger if exists employees_prepare on public.employees;
create trigger employees_prepare before insert or update on public.employees
  for each row execute function private.employees_prepare();

create or replace function private.is_admin(tok uuid) returns boolean
language sql stable as $$
  select exists (select 1 from public.admin_sessions where token = tok and expires_at > now())
$$;

-- ---------------------------------------------------------------------------
-- 4. Public functions (the only things the website can call)
-- ---------------------------------------------------------------------------

-- Employee check. Returns {ok:true, token, guest:{...}} or {ok:false} or {ok:false, locked:true}.
create or replace function public.claim_qr(p_id text, p_mobile text, p_nid text)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  v_id  text := left(private.norm_code(p_id), 40);
  v_mob text := left(private.norm_mobile(p_mobile), 20);
  v_nid text := left(private.norm_code(p_nid), 30);
  e public.employees;
  fails int;
  tok uuid;
begin
  -- 5 failed tries in 10 minutes on the same ID or the same mobile locks that ID/mobile for a while
  select count(*) into fails from public.activity_log
   where type = 'failed' and created_at > now() - interval '10 minutes'
     and (employee_id = v_id or mobile_entered = v_mob);
  if fails >= 5 then
    return jsonb_build_object('ok', false, 'locked', true);
  end if;

  select * into e from public.employees where id = v_id;

  if found and e.mobile = v_mob
     and (e.national_id_hash is null or e.national_id_hash = private.hash_nid(v_nid)) then
    insert into public.claims (employee_id) values (e.id) returning token into tok;
    insert into public.activity_log (type, employee_id, name, mobile_entered, nid_last4)
      values ('success', e.id, e.name, v_mob, right(v_nid, 4));
    return jsonb_build_object('ok', true, 'token', tok, 'guest', jsonb_build_object(
      'id', e.id, 'name', e.name, 'route', e.route, 'dep', e.dep_acc, 'category', e.category));
  end if;

  insert into public.activity_log (type, employee_id, mobile_entered, nid_last4)
    values ('failed', v_id, v_mob, right(v_nid, 4));
  return jsonb_build_object('ok', false);
end $$;

-- Called when the employee taps Download. Needs the token from claim_qr, so it cannot be faked.
create or replace function public.log_download(p_token uuid)
returns boolean language plpgsql security definer set search_path = '' as $$
declare e public.employees; c public.claims;
begin
  select * into c from public.claims where token = p_token and expires_at > now();
  if not found then return false; end if;
  select * into e from public.employees where id = c.employee_id;
  insert into public.activity_log (type, employee_id, name) values ('download', e.id, e.name);
  return true;
end $$;

-- Admin login. Returns a session token, or null when the password is wrong.
create or replace function public.admin_login(p_password text)
returns uuid language plpgsql security definer set search_path = '' as $$
declare ok boolean; tok uuid;
begin
  if (select count(*) from public.admin_attempts where created_at > now() - interval '10 minutes') >= 8 then
    return null;
  end if;
  select value = extensions.crypt(coalesce(p_password,''), value) into ok from private.config where key = 'admin_hash';
  if not coalesce(ok, false) then
    insert into public.admin_attempts default values;
    return null;
  end if;
  delete from public.admin_sessions where expires_at < now();
  insert into public.admin_sessions default values returning token into tok;
  return tok;
end $$;

create or replace function public.admin_get_log(p_token uuid)
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_admin(p_token) then raise exception 'unauthorized'; end if;
  return coalesce((
    select jsonb_agg(jsonb_build_object(
             'type', type, 'created_at', created_at, 'employee_id', employee_id, 'name', name,
             'mobile', mobile_entered, 'nid4', nid_last4) order by created_at desc)
    from public.activity_log), '[]'::jsonb);
end $$;

create or replace function public.admin_clear_log(p_token uuid)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if not private.is_admin(p_token) then raise exception 'unauthorized'; end if;
  delete from public.activity_log where true;
  return true;
end $$;

-- Only these five functions are callable from the website.
revoke execute on function public.claim_qr(text,text,text), public.log_download(uuid),
  public.admin_login(text), public.admin_get_log(uuid), public.admin_clear_log(uuid) from public;
grant  execute on function public.claim_qr(text,text,text), public.log_download(uuid),
  public.admin_login(text), public.admin_get_log(uuid), public.admin_clear_log(uuid) to anon, authenticated;

-- ---------------------------------------------------------------------------
-- 5. Quick self-test (optional). Uncomment, run, then delete the test row.
-- ---------------------------------------------------------------------------
-- insert into public.employees (id,name,route,dep_acc,category,mobile,national_id)
--   values ('XC-0042','Mona Adel Hassan','Cairo – Route 3','Finance','VIP','1012345678','29001011234567');
-- select public.claim_qr('xc-0042', '+20 101 234 5678', '29001011234567');
-- delete from public.employees where id = 'XC-0042';
