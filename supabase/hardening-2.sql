-- ============================================================
--  Enactus Alex - hardening, part 2
--  Run AFTER security-patch.sql and sync-guard.sql. Safe to run twice.
--   * sessions end after 30 days unused, or 90 days in total
--   * a first sign-up always waits for the admin, even when
--     "approve new devices" is off
--   * photos are only sent to people who may see that committee
--   * the President and Vice President can save every committee
--   * a phone number typed for a NEW member is kept
--  If any step fails, nothing is changed.
-- ============================================================
begin;
do $$
declare f text; n int; src text;
begin
  if to_regprocedure('public.mnc_push_inner(text,jsonb)') is null or to_regprocedure('public.mnc_register_inner(text,text,text)') is null then
    raise exception 'Run supabase/security-patch.sql first. Nothing was changed.';
  end if;
  if (select prosrc from pg_proc where oid = 'public.mnc_push(text,jsonb)'::regprocedure) not like '%\_\_base%' then
    raise exception 'Run supabase/sync-guard.sql first. Nothing was changed.';
  end if;
  foreach f in array array['mnc_state','mnc_photos'] loop
    insert into public.mnc_fn_backup(name, def)
      select p.proname, pg_get_functiondef(p.oid) from pg_proc p join pg_namespace s on s.oid=p.pronamespace
       where s.nspname='public' and p.proname=f and not exists(select 1 from public.mnc_fn_backup b where b.name=f);
    if to_regprocedure('public.'||f||'_inner(text)') is not null then continue; end if;
    select count(*), max(p.prosrc) into n, src from pg_proc p join pg_namespace s on s.oid=p.pronamespace
     where s.nspname='public' and p.proname=f;
    if n <> 1 or to_regprocedure('public.'||f||'(text)') is null then raise exception 'Unexpected version of %. Nothing was changed.', f; end if;
    if src ~ (f||'\.') then raise exception '% cannot be wrapped. Nothing was changed.', f; end if;
    execute format('alter function public.%I(text) rename to %I', f, f||'_inner');
  end loop;
end $$;

-- ---------- sessions end ----------
create index if not exists mnc_sessions_live_idx on public.mnc_sessions (last_seen) where not revoked;
create or replace function public.mnc_sweep_sessions()
returns void language sql security definer set search_path = public, extensions as $$
  update public.mnc_sessions set revoked = true
   where not revoked and (last_seen < now() - interval '30 days' or created_at < now() - interval '90 days');
$$;

-- every open app calls this regularly, so old sessions are closed for all functions
create or replace function public.mnc_state(tok text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
begin
  perform public.mnc_sweep_sessions();
  return public.mnc_state_inner(tok);
end $$;

-- ---------- photos: only the people you can see ----------
create or replace function public.mnc_photos(tok text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare a public.mnc_auth; r jsonb;
begin
  perform public.mnc_sweep_sessions();
  a := public.mnc_who(tok);
  if a.member_id is null or not a.active then return jsonb_build_object('ok',false,'err','auth'); end if;
  r := public.mnc_photos_inner(tok);
  if public.mnc_sees_all(a) then return r; end if;
  return (select coalesce(jsonb_object_agg(p.key, p.value),'{}'::jsonb) from jsonb_each(r) p
           where p.key = a.member_id
              or p.key in (select m->>'id' from public.team_state t,
                             jsonb_array_elements(case when jsonb_typeof(t.data->'__c'->a.comm->'members')='array'
                                                       then t.data->'__c'->a.comm->'members' else '[]'::jsonb end) m
                            where t.id = 1));
end $$;

-- ---------- first sign-up always waits for approval ----------
create or replace function public.mnc_register(nm text, pin text, dev text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare r jsonb; ip text; mid text;
begin
  ip := public.mnc_ip_hash(); dev := coalesce(dev,'');
  if length(dev) < 6 or length(dev) > 100 then return jsonb_build_object('ok',false,'err','bad'); end if;
  if public.mnc_source_locked(dev, ip) then return jsonb_build_object('ok',false,'err','locked'); end if;
  r := public.mnc_register_inner(nm, pin, dev);
  if coalesce((r->>'ok')::boolean,false) then
    mid := r->>'member_id';
    update public.mnc_auth set active = false where member_id = mid;
    update public.mnc_sessions set revoked = true where member_id = mid;
    insert into public.mnc_devices(member_id, device_id, status) values (mid, dev, 'pending')
      on conflict (member_id, device_id) do update set status = 'pending', created_at = now();
    return jsonb_build_object('ok',false,'err','pending','mid',mid);
  end if;
  if coalesce(r->>'err','') <> 'pending' then
    insert into public.mnc_attempts(device_id, ok, ip_hash) values (dev, false, ip);
  end if;
  return r;
end $$;

-- ---------- save ----------
create or replace function public.mnc_push(tok text, data jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
#variable_conflict use_variable
declare a public.mnc_auth; nd jsonb; k text; mem jsonb; base text; cur timestamptz; old jsonb; box jsonb; top boolean; may text[]; wrote boolean := false;
begin
  nd := data;
  a := public.mnc_who(tok);
  if a.member_id is null then return jsonb_build_object('ok',false,'err','auth'); end if;
  if not a.active then return jsonb_build_object('ok',false,'err','disabled'); end if;
  if a.role <> 'admin' and coalesce(a.pos,'member') not in ('head','president','vice') then
    return jsonb_build_object('ok',false,'err','denied');
  end if;
  if nd is null or jsonb_typeof(nd) <> 'object' then return jsonb_build_object('ok',false,'err','empty'); end if;
  base := nd->>'__base';   -- the server copy this save was merged with
  nd := nd - '__base';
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
  select t.updated_at, t.data into cur, old from public.team_state t where t.id = 1 for update;
  if base is not null and cur is not null then
    begin
      if base::timestamptz is distinct from cur then return jsonb_build_object('ok',false,'err','stale'); end if;
    exception when invalid_datetime_format or datetime_field_overflow then
      return jsonb_build_object('ok',false,'err','stale');
    end;
  end if;
  if a.role = 'admin' then return public.mnc_push_inner(tok, nd); end if;

  top := a.pos in ('president','vice');
  -- an old page sends no base; let it touch its own committee only
  may := case when top and base is not null then array['mm','hr','pr','pm','ps'] else array_remove(array[a.comm], null) end;
  if cardinality(may) = 0 then return jsonb_build_object('ok',false,'err','nocomm'); end if;
  old := coalesce(old,'{}'::jsonb);
  if jsonb_typeof(old->'__c') is distinct from 'object' then old := jsonb_set(old,'{__c}','{}'::jsonb,true); end if;
  foreach k in array may loop
    box := nd->'__c'->k;
    if jsonb_typeof(box) is distinct from 'object' then continue; end if;
    -- only the admin changes a stored number; a new member keeps the number typed for them
    select coalesce(jsonb_agg(jsonb_set(e,'{phone}',
             to_jsonb(case when o2.id is not null then coalesce(o2.phone,'') else left(coalesce(e->>'phone',''),40) end)) order by n),'[]'::jsonb)
      into mem
      from jsonb_array_elements(case when jsonb_typeof(box->'members')='array' then box->'members' else '[]'::jsonb end) with ordinality as z(e,n)
      left join (select distinct on (x->>'id') x->>'id' as id, x->>'phone' as phone
                   from jsonb_array_elements(case when jsonb_typeof(old->'__c'->k->'members')='array' then old->'__c'->k->'members' else '[]'::jsonb end) x) o2
        on o2.id = e->>'id'
     where jsonb_typeof(e) = 'object';
    old := jsonb_set(old, array['__c',k], jsonb_set(box,'{members}',mem,true), true);
    wrote := true;
  end loop;
  if not wrote then return jsonb_build_object('ok',false,'err','empty'); end if;
  -- leadership announcements live beside the committees
  if top and base is not null and jsonb_typeof(nd->'hn') = 'array' then old := jsonb_set(old,'{hn}',nd->'hn',true); end if;
  insert into public.team_state(id, data, updated_at) values (1, old, now())
    on conflict (id) do update set data = excluded.data, updated_at = excluded.updated_at;
  return jsonb_build_object('ok',true,'updated_at',now());
end $$;

revoke execute on function public.mnc_state_inner(text), public.mnc_photos_inner(text), public.mnc_sweep_sessions()
  from public, anon, authenticated;
grant execute on function public.mnc_state(text), public.mnc_photos(text), public.mnc_register(text,text,text), public.mnc_push(text,jsonb)
  to anon, authenticated;
commit;
notify pgrst, 'reload schema';
select 'hardening part 2 ready' as result;
