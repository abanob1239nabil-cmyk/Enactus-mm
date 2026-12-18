-- ============================================================
--  Enactus Alex - sync guard
--  Run AFTER supabase/security-patch.sql. Safe to run twice.
--  Two phones saving at the same moment can no longer overwrite each other:
--  a save that was merged with an older copy is refused with "stale", and the
--  app reads the new copy, merges and saves again.
--  Pages without this feature keep working; they are just not protected.
-- ============================================================
begin;
do $$ begin
  if to_regprocedure('public.mnc_push_inner(text,jsonb)') is null then
    raise exception 'Run supabase/security-patch.sql first. Nothing was changed.';
  end if;
end $$;

create or replace function public.mnc_push(tok text, data jsonb)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
#variable_conflict use_variable
declare a public.mnc_auth; nd jsonb; k text; mem jsonb; base text; cur timestamptz;
begin
  nd := data;
  a := public.mnc_who(tok);
  if a.member_id is null then return jsonb_build_object('ok',false,'err','auth'); end if;
  if not a.active then return jsonb_build_object('ok',false,'err','disabled'); end if;
  if a.role <> 'admin' and coalesce(a.pos,'member') not in ('head','president','vice') then
    return jsonb_build_object('ok',false,'err','denied');
  end if;
  if nd is null or jsonb_typeof(nd) <> 'object' then return jsonb_build_object('ok',false,'err','empty'); end if;
  base := nd->>'__base';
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
  -- the row stays locked until this save ends, so the check and the write are one step
  select t.updated_at into cur from public.team_state t where t.id = 1 for update;
  if base is not null and cur is not null then
    begin
      if base::timestamptz is distinct from cur then
        return jsonb_build_object('ok',false,'err','stale');
      end if;
    exception when invalid_datetime_format or datetime_field_overflow then
      return jsonb_build_object('ok',false,'err','stale');
    end;
  end if;
  return public.mnc_push_inner(tok, nd);
end $$;
grant execute on function public.mnc_push(text,jsonb) to anon, authenticated;
commit;
notify pgrst, 'reload schema';
select 'sync guard ready' as result;
