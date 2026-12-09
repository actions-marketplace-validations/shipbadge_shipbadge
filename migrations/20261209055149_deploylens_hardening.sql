-- deploylens hardening (review fixes), on top of 20261209052004_deploylens_init.sql:
--   * a second, wider quota bucket per network (IPv4 /24, IPv6 /48), kept in the same table under
--     its own HMAC key, so rotating addresses inside one network does not multiply the quota
--   * scan_begin also returns when a cached report was stored (cached_at)
--   * scan_finish refuses a missing status, and gives the wide bucket back on a refund
--   * scan_maintenance closes scans that never reported back (status still null after 5 minutes)
--     and gives their scan and global slot back on the day they started

alter table scan.scan_request add column wide_key text;

-- New signature (adds p_wide_key and p_wide_limit), so the old function is replaced, not edited.
drop function public.scan_begin(text, text, text, int, int, int, int);

create function public.scan_begin(
  p_ip_key        text,
  p_wide_key      text,
  p_host          text,
  p_mode          text,
  p_daily_limit   int,
  p_wide_limit    int,
  p_req_ceiling   int,
  p_global_cap    int,
  p_cache_ttl_sec int
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_now      timestamptz := now();
  v_day      date := (v_now at time zone 'utc')::date;
  v_retry    int := greatest(1, ceil(extract(epoch from
               (((v_now at time zone 'utc')::date + 1)::timestamp - (v_now at time zone 'utc'))))::int);
  v_requests int;
  v_scans    int;
  v_wide     int;
  v_report   jsonb;
  v_cached   timestamptz;
  v_id       uuid;
begin
  if p_ip_key is null or length(p_ip_key) < 16 or p_wide_key is null or length(p_wide_key) < 16
     or p_wide_key = p_ip_key then
    raise exception 'ip_key and wide_key required' using errcode = '22023';
  end if;

  if random() < 0.02 then
    perform public.scan_maintenance();
  end if;

  -- 1. count the request under a row lock
  insert into scan.quota_day as q (ip_key, day, scans, requests)
  values (p_ip_key, v_day, 0, 1)
  on conflict (ip_key, day) do update set requests = q.requests + 1
  returning q.requests, q.scans into v_requests, v_scans;

  -- 2. request ceiling
  if v_requests > p_req_ceiling then
    return jsonb_build_object('decision', 'request_ceiling', 'retry_after', v_retry);
  end if;

  -- 3. fresh cache hit: no scan spent
  if p_cache_ttl_sec > 0 then
    select c.report, c.created_at into v_report, v_cached
      from scan.scan_cache c
     where c.host = p_host and c.mode = p_mode
       and c.created_at > v_now - make_interval(secs => p_cache_ttl_sec);
    if found then
      return jsonb_build_object('decision', 'cache_hit', 'report', v_report,
                                'cached_at', v_cached, 'retry_after', 0);
    end if;
  end if;

  -- 4. per-client daily scans
  if v_scans >= p_daily_limit then
    return jsonb_build_object('decision', 'daily_limit', 'retry_after', v_retry);
  end if;

  -- 5. per-network daily scans (the wider bucket)
  insert into scan.quota_day as q (ip_key, day, scans, requests)
  values (p_wide_key, v_day, 0, 1)
  on conflict (ip_key, day) do update set requests = q.requests + 1
  returning q.scans into v_wide;
  if v_wide >= p_wide_limit then
    return jsonb_build_object('decision', 'daily_limit', 'retry_after', v_retry);
  end if;

  -- 6. global cap
  insert into scan.global_day (day, scans) values (v_day, 0) on conflict (day) do nothing;
  update scan.global_day g set scans = g.scans + 1 where g.day = v_day and g.scans < p_global_cap;
  if not found then
    return jsonb_build_object('decision', 'global_cap', 'retry_after', v_retry);
  end if;

  -- 7. spend the scan on both buckets and log it
  update scan.quota_day q set scans = q.scans + 1
   where q.day = v_day and q.ip_key in (p_ip_key, p_wide_key);
  insert into scan.scan_request (host, mode, ip_key, wide_key) values (p_host, p_mode, p_ip_key, p_wide_key)
  returning id into v_id;

  return jsonb_build_object('decision', 'allowed', 'scan_id', v_id, 'retry_after', 0);
end;
$$;

-- Give a scan's slots back on the day it started (per-client, per-network and global).
create function scan.release_slots(p_ip_key text, p_wide_key text, p_created timestamptz)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_day date := (p_created at time zone 'utc')::date;
begin
  update scan.quota_day q set scans = q.scans - 1
   where q.day = v_day and q.scans > 0 and q.ip_key in (p_ip_key, coalesce(p_wide_key, p_ip_key));
  update scan.global_day g set scans = g.scans - 1 where g.day = v_day and g.scans > 0;
end;
$$;
revoke all on function scan.release_slots(text, text, timestamptz) from public, anon, authenticated;

create or replace function public.scan_finish(
  p_id          uuid,
  p_status      int,
  p_code        text,
  p_duration_ms int,
  p_cpu_ms      int,
  p_score       int,
  p_ai_score    int,
  p_refund      boolean,
  p_report      jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  r scan.scan_request%rowtype;
begin
  if p_status is null then
    raise exception 'status required' using errcode = '22023';
  end if;

  update scan.scan_request s
     set status = p_status, code = left(p_code, 64), duration_ms = p_duration_ms, cpu_ms = p_cpu_ms,
         score = p_score, ai_score = p_ai_score
   where s.id = p_id and s.status is null
  returning s.* into r;
  if not found then
    return jsonb_build_object('ok', false, 'reason', 'unknown_or_finished');
  end if;

  if p_refund then
    perform scan.release_slots(r.ip_key, r.wide_key, r.created_at);
  elsif p_status = 200 and p_report is not null then
    insert into scan.scan_cache as c (host, mode, report, created_at)
    values (r.host, r.mode, p_report, now())
    on conflict (host, mode) do update set report = excluded.report, created_at = excluded.created_at;
  end if;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.scan_maintenance()
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_today date := (now() at time zone 'utc')::date;
  v_abandoned int := 0;
  v_quota int;
  v_global int;
  v_requests int;
  v_cache int;
  r record;
begin
  -- Scans that started but never reported back (a crashed instance): close them and give the slots back.
  for r in
    select s.id, s.ip_key, s.wide_key, s.created_at
      from scan.scan_request s
     where s.status is null and s.created_at < now() - interval '5 minutes'
     for update skip locked
  loop
    update scan.scan_request s set status = 0, code = 'ABANDONED' where s.id = r.id;
    perform scan.release_slots(r.ip_key, r.wide_key, r.created_at);
    v_abandoned := v_abandoned + 1;
  end loop;

  delete from scan.quota_day where day < v_today - 1;
  get diagnostics v_quota = row_count;
  delete from scan.global_day where day < v_today - 7;
  get diagnostics v_global = row_count;
  delete from scan.scan_request where created_at < now() - interval '14 days';
  get diagnostics v_requests = row_count;
  -- Cache rows are served only inside their TTL (at most a day); keep them 2 days for inspection.
  delete from scan.scan_cache where created_at < now() - interval '2 days';
  get diagnostics v_cache = row_count;
  return jsonb_build_object(
    'abandoned', v_abandoned, 'quota_day', v_quota, 'global_day', v_global,
    'scan_request', v_requests, 'scan_cache', v_cache
  );
end;
$$;

revoke all on function public.scan_maintenance() from public, anon, authenticated;
revoke all on function public.scan_begin(text, text, text, text, int, int, int, int, int)
  from public, anon, authenticated;
revoke all on function public.scan_finish(uuid, int, text, int, int, int, int, boolean, jsonb)
  from public, anon, authenticated;
grant execute on function public.scan_maintenance() to service_role;
grant execute on function public.scan_begin(text, text, text, text, int, int, int, int, int) to service_role;
grant execute on function public.scan_finish(uuid, int, text, int, int, int, int, boolean, jsonb)
  to service_role;
