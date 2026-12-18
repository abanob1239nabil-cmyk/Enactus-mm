-- ============================================================
--  Enactus Alex - security patch
--  Supabase -> SQL Editor -> paste all -> Run. Safe to run twice.
--  Run this BEFORE uploading the patched index.html.
--  No team data is deleted. If any step fails, nothing is changed.
--
--  BEFORE YOU RUN IT, check who is really a head:
--     select name, comm, pos, active from public.mnc_auth where role='head' order by comm, name;
--  After this patch only pos = head / president / vice can save team data.
--  Anyone with pos = 'member' becomes read-only.
-- ============================================================
begin;

-- ---------- 0. keep a copy of every function this patch touches ----------
create table if not exists public.mnc_fn_backup (
  name text, def text not null, saved_at timestamptz not null default now()
);
alter table public.mnc_fn_backup enable row level security;
revoke all on public.mnc_fn_backup from public, anon, authenticated;
insert into public.mnc_fn_backup(name, def)
  select p.proname, pg_get_functiondef(p.oid)
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
   where n.nspname = 'public'
     and p.proname in ('mnc_login','mnc_register','mnc_req_role','mnc_push')
     and not exists (select 1 from public.mnc_fn_backup b where b.name = p.proname);

-- ---------- 1. attempt limits that a changed device id cannot reset ----------
alter table public.mnc_attempts add column if not exists ip_hash text;
create index if not exists mnc_attempts_dev_idx on public.mnc_attempts (device_id, at);
create index if not exists mnc_attempts_mid_idx on public.mnc_attempts (member_id, at);
create index if not exists mnc_attempts_ip_idx  on public.mnc_attempts (ip_hash, at);

create or replace function public.mnc_ip_hash()
returns text language plpgsql stable security definer set search_path = public, extensions as $$
declare h json; ip text;
begin
  begin
    h := nullif(current_setting('request.headers', true),'')::json;
  exception when others then return null;
  end;
  ip := coalesce(nullif(h->>'cf-connecting-ip',''), nullif(btrim(split_part(coalesce(h->>'x-forwarded-for',''),',',1)),''));
  if ip is null then return null; end if;
  return encode(digest('mnc|'||ip,'sha256'),'hex');
end $$;

-- per device: 5 in 15 minutes, 20 a day.  per network: 40 in 15 minutes, 200 a day.
create or replace function public.mnc_source_locked(dev text, ip text)
returns boolean language plpgsql security definer set search_path = public, extensions as $$
begin
  -- one request at a time per network, so parallel guesses cannot slip past the count
  perform pg_advisory_xact_lock(hashtextextended('mnc-ip|'||coalesce(ip, dev, ''), 0));
  return (select count(*) filter (where t.at > now() - interval '15 minutes') >= 5 or count(*) >= 20
            from public.mnc_attempts t
           where t.device_id = dev and not t.ok and t.at > now() - interval '1 day')
      or (ip is not null and
         (select count(*) filter (where t.at > now() - interval '15 minutes') >= 40 or count(*) >= 200
            from public.mnc_attempts t
           where t.ip_hash = ip and not t.ok and t.at > now() - interval '1 day'));
end $$;

-- per account: 5 in 15 minutes, 20 a day, counted only from phones that are NOT the
-- person's own. Someone guessing therefore cannot lock the owner out of their phone.
create or replace function public.mnc_account_locked(mid text, dev text)
returns boolean language plpgsql security definer set search_path = public, extensions as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('mnc-acct|'||mid, 0));
  if exists(select 1 from public.mnc_auth a where a.member_id = mid and a.device_id = dev)
     or exists(select 1 from public.mnc_sessions s where s.member_id = mid and s.device_id = dev) then
    return false;
  end if;
  return (select count(*) filter (where t.at > now() - interval '15 minutes') >= 5 or count(*) >= 20
            from public.mnc_attempts t
           where t.member_id = mid and not t.ok and t.at > now() - interval '1 day'
             and not exists(select 1 from public.mnc_auth a where a.member_id = mid and a.device_id = t.device_id)
             and not exists(select 1 from public.mnc_sessions s where s.member_id = mid and s.device_id = t.device_id));
end $$;

-- Finds ONE account and checks its secret. The PIN is never compared with everybody's.
--   8+ characters : the admin code
--   with a name   : that person
--   without name  : only an account already tied to this phone
create or replace function public.mnc_verify(nm text, pin text, dev text, out acc public.mnc_auth, out err text)
language plpgsql security definer set search_path = public, extensions as $$
declare q text; ip text; ids text[]; i text; x public.mnc_auth;
begin
  pin := coalesce(pin,''); dev := coalesce(dev,''); q := public.mnc_norm(nm); ip := public.mnc_ip_hash();
  if length(pin) < 4 or length(pin) > 72 or length(dev) < 6 or length(dev) > 100 then err := 'bad'; return; end if;
  if public.mnc_source_locked(dev, ip) then err := 'locked'; return; end if;

  if length(pin) >= 8 then
    select array_agg(a.member_id order by a.member_id) into ids from public.mnc_auth a
     where a.role = 'admin' and a.active;
  elsif q <> '' then
    select array_agg(a.member_id order by a.member_id) into ids from public.mnc_auth a
     where a.role <> 'admin' and a.pin_hash is not null and public.mnc_norm(a.name) = q;
    if ids is null then
      select array_agg(a.member_id) into ids from public.mnc_auth a
       where a.role <> 'admin' and a.pin_hash is not null and public.mnc_norm(a.name) like q || ' %';
      if cardinality(ids) > 1 then ids := null; end if;
    end if;
  else
    select array_agg(a.member_id order by a.member_id) into ids from public.mnc_auth a
     where a.role <> 'admin' and a.pin_hash is not null and a.device_id = dev;
    if ids is null then err := 'name'; return; end if;
  end if;

  if ids is null then
    perform crypt(pin, gen_salt('bf',8));   -- same work as a real check
    insert into public.mnc_attempts(device_id, ok, ip_hash) values (dev, false, ip);
    err := 'bad'; return;
  end if;

  foreach i in array ids loop
    if public.mnc_account_locked(i, dev) then err := 'locked'; return; end if;
  end loop;
  foreach i in array ids loop
    select * into x from public.mnc_auth a where a.member_id = i;
    if x.pin_hash = crypt(pin, x.pin_hash) then acc := x; err := null; return; end if;
  end loop;
  foreach i in array ids loop
    insert into public.mnc_attempts(device_id, member_id, ok, ip_hash) values (dev, i, false, ip);
  end loop;
  err := 'bad';
end $$;

-- ---------- 2. sign in ----------
do $$
declare r record;
begin
  for r in select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace
            where n.nspname='public' and p.proname in ('mnc_login','mnc_req_role')
  loop execute 'drop function '||r.sig; end loop;
end $$;

create function public.mnc_login(pin text, dev text, nm text default null)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
#variable_conflict use_variable
declare v record; a public.mnc_auth; e text; tok text; ap boolean;
begin
  select * into v from public.mnc_verify(nm, pin, dev);
  a := v.acc; e := v.err;
  if e is not null then return jsonb_build_object('ok',false,'err',e); end if;
  if not a.active then return jsonb_build_object('ok',false,'err','pending'); end if;
  if a.role <> 'admin' then
    select coalesce((select (c.val #>> '{}')::boolean from public.mnc_cfg c where c.key='approve_devices'), true) into ap;
    if a.device_id is not null and a.device_id <> dev and ap then
      insert into public.mnc_devices(member_id, device_id, status) values (a.member_id, dev, 'pending')
        on conflict (member_id, device_id) do update set status = 'pending', created_at = now();
      return jsonb_build_object('ok',false,'err','pending');
    elsif a.device_id is distinct from dev then
      update public.mnc_auth t set device_id = dev, device_at = now() where t.member_id = a.member_id;
    end if;
  end if;
  tok := encode(gen_random_bytes(24),'hex');
  insert into public.mnc_sessions(token_hash, member_id, device_id, role)
    values (encode(digest(tok,'sha256'),'hex'), a.member_id, dev, a.role);
  insert into public.mnc_attempts(device_id, member_id, ok, ip_hash) values (dev, a.member_id, true, public.mnc_ip_hash());
  return jsonb_build_object('ok',true,'token',tok,'member_id',a.member_id,'role',a.role);
end $$;

-- A person may ask for a committee, never for a position. The admin sets positions.
create function public.mnc_req_role(nm text, pin text, comm text, pos text default null, dev text default '')
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
#variable_conflict use_variable
declare v record; a public.mnc_auth; e text;
begin
  comm := nullif(btrim(coalesce(comm,'')),'');
  if comm is null or comm not in ('mm','hr','pr','pm','ps') then
    return jsonb_build_object('ok',false,'err','comm');
  end if;
  select * into v from public.mnc_verify(nm, pin, dev);
  a := v.acc; e := v.err;
  if e is not null then return jsonb_build_object('ok',false,'err',e); end if;
  if a.role = 'admin' then return jsonb_build_object('ok',false,'err','denied'); end if;
  update public.mnc_auth t set req_comm = comm, req_pos = 'member' where t.member_id = a.member_id;
  return jsonb_build_object('ok',true,'comm',a.comm,'pos',a.pos,'req_comm',comm);
end $$;
-- position requests already waiting could have been planted; the admin list never showed them
update public.mnc_auth set req_pos = 'member' where req_pos is not null and req_pos <> 'member';

-- ---------- 3. register and save: keep the live functions, put checks in front ----------
do $$
declare f text; n int; src text;
begin
  foreach f in array array['mnc_register','mnc_push'] loop
    if exists(select 1 from pg_proc p join pg_namespace s on s.oid=p.pronamespace
               where s.nspname='public' and p.proname = f||'_inner') then continue; end if;
    select count(*), max(p.prosrc) into n, src from pg_proc p join pg_namespace s on s.oid=p.pronamespace
     where s.nspname='public' and p.proname = f;
    if n <> 1 then raise exception 'Expected one % function, found %. Nothing was changed.', f, n; end if;
    if src ~ (f||'\.') then
      raise exception '% is an old version that cannot be wrapped. Run the v27 SQL first. Nothing was changed.', f;
    end if;
    execute format('alter function public.%I(%s) rename to %I', f,
      case f when 'mnc_push' then 'text,jsonb' else 'text,text,text' end, f||'_inner');
  end loop;
end $$;

create or replace function public.mnc_register(nm text, pin text, dev text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare r jsonb; ip text;
begin
  ip := public.mnc_ip_hash(); dev := coalesce(dev,'');
  if length(dev) < 6 or length(dev) > 100 then return jsonb_build_object('ok',false,'err','bad'); end if;
  if public.mnc_source_locked(dev, ip) then return jsonb_build_object('ok',false,'err','locked'); end if;
  r := public.mnc_register_inner(nm, pin, dev);
  if coalesce((r->>'ok')::boolean,false) is not true and coalesce(r->>'err','') <> 'pending' then
    insert into public.mnc_attempts(device_id, ok, ip_hash) values (dev, false, ip);
  end if;
  return r;
end $$;

create or replace function public.mnc_safe_photo(p text)
returns text language sql immutable as $$
  select case when p ~ '^https://[A-Za-z0-9._~:/?#@!$&()*+,;=%-]+$'
                or p ~ '^data:image/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$' then p else '' end;
$$;

create or replace function public.mnc_push(tok text, data jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
#variable_conflict use_variable
declare a public.mnc_auth; nd jsonb; k text; mem jsonb;
begin
  nd := data;
  a := public.mnc_who(tok);
  if a.member_id is null then return jsonb_build_object('ok',false,'err','auth'); end if;
  if not a.active then return jsonb_build_object('ok',false,'err','disabled'); end if;
  if a.role <> 'admin' and coalesce(a.pos,'member') not in ('head','president','vice') then
    return jsonb_build_object('ok',false,'err','denied');
  end if;
  if nd is null or jsonb_typeof(nd) <> 'object' then return jsonb_build_object('ok',false,'err','empty'); end if;
  if jsonb_path_exists(nd, '$.**.id ? (@.type() == "string" && !(@ like_regex "^[A-Za-z0-9_.-]{1,80}$"))') then
    return jsonb_build_object('ok',false,'err','badid');
  end if;
  if jsonb_typeof(nd->'__c') = 'object' then
    for k in select jsonb_object_keys(nd->'__c') loop
      if jsonb_typeof(nd->'__c'->k->'members') = 'array' then
        select coalesce(jsonb_agg(case when jsonb_typeof(m) = 'object' and m ? 'photo'
                 then jsonb_set(m,'{photo}',to_jsonb(coalesce(public.mnc_safe_photo(m->>'photo'),''))) else m end order by o),'[]'::jsonb)
          into mem from jsonb_array_elements(nd->'__c'->k->'members') with ordinality as z(m,o);
        nd := jsonb_set(nd, array['__c',k,'members'], mem);
      end if;
    end loop;
  end if;
  return public.mnc_push_inner(tok, nd);
end $$;

-- ---------- 4. photos: no anonymous upload, overwrite, delete or listing ----------
-- Existing public photo links keep working: the bucket itself stays public.
do $$
declare r record;
begin
  for r in select policyname from pg_policies where schemaname='storage' and tablename='objects'
              and (coalesce(qual,'')||coalesce(with_check,'')) like '%mnc-photos%'
  loop execute format('drop policy %I on storage.objects', r.policyname); end loop;
end $$;

-- created only when the server does not have them yet
do $$
begin
  if not exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
                 where n.nspname='public' and p.proname='mnc_photo_put') then
    execute $f$
    create function public.mnc_photo_put(tok text, mid text, data text)
    returns jsonb language plpgsql security definer set search_path = public, extensions as $b$
    #variable_conflict use_variable
    declare a public.mnc_auth; c text;
    begin
      a := public.mnc_who(tok);
      if a.member_id is null or not a.active then return jsonb_build_object('ok',false,'err','auth'); end if;
      if coalesce(public.mnc_safe_photo(data),'') = '' or data not like 'data:image/%' or length(data) > 400000 then
        return jsonb_build_object('ok',false,'err','bad');
      end if;
      select e.key into c from public.team_state t, jsonb_each(t.data->'__c') e
       where t.id = 1 and jsonb_path_exists(e.value, '$.members[*] ? (@.id == $m)', jsonb_build_object('m',mid)) limit 1;
      if c is null then return jsonb_build_object('ok',false,'err','mid'); end if;
      if a.role <> 'admin' then
        if not (coalesce(a.pos,'') in ('president','vice') or (a.pos = 'head' and a.comm = c)) then
          return jsonb_build_object('ok',false,'err','denied');
        end if;
        if exists(select 1 from public.mnc_photos p where p.member_id = mid) then
          return jsonb_build_object('ok',false,'err','exists');
        end if;
      end if;
      insert into public.mnc_photos(member_id, data_url, updated_at) values (mid, data, now())
        on conflict (member_id) do update set data_url = excluded.data_url, updated_at = now();
      return jsonb_build_object('ok',true);
    end $b$ $f$;
  end if;
  if not exists(select 1 from pg_proc p join pg_namespace n on n.oid=p.pronamespace
                 where n.nspname='public' and p.proname='mnc_photo_del') then
    execute $f$
    create function public.mnc_photo_del(tok text, mid text)
    returns jsonb language plpgsql security definer set search_path = public, extensions as $b$
    #variable_conflict use_variable
    declare a public.mnc_auth;
    begin
      a := public.mnc_who(tok);
      if a.member_id is null or not a.active then return jsonb_build_object('ok',false,'err','auth'); end if;
      if a.role <> 'admin' then return jsonb_build_object('ok',false,'err','denied'); end if;
      delete from public.mnc_photos p where p.member_id = mid;
      return jsonb_build_object('ok',true);
    end $b$ $f$;
  end if;
end $$;

-- ---------- 5. who may call what ----------
-- mnc_who returned the whole account row, PIN hash included, to anyone holding a token.
revoke execute on function
  public.mnc_who(text), public.mnc_ip_hash(), public.mnc_source_locked(text,text),
  public.mnc_account_locked(text,text), public.mnc_verify(text,text,text),
  public.mnc_register_inner(text,text,text), public.mnc_push_inner(text,jsonb), public.mnc_safe_photo(text)
from public, anon, authenticated;
grant execute on function
  public.mnc_login(text,text,text), public.mnc_req_role(text,text,text,text,text),
  public.mnc_register(text,text,text), public.mnc_push(text,jsonb),
  public.mnc_photo_put(text,text,text), public.mnc_photo_del(text,text)
to anon, authenticated;

commit;
notify pgrst, 'reload schema';

-- Check 1: who can save now. Fix a wrong position in the app's admin panel.
select name, comm, pos, active, (coalesce(pos,'member') in ('head','president','vice')) as can_save
  from public.mnc_auth where role <> 'admin' order by comm, name;

-- Check 2 (run on its own): every storage policy left. None should allow anon to write.
--   select policyname, cmd, roles, qual, with_check from pg_policies where schemaname='storage';

-- LAST STEP, after the new index.html is live: sign every device out once, so a token
-- stolen earlier stops working.
--   update public.mnc_sessions set revoked = true;
