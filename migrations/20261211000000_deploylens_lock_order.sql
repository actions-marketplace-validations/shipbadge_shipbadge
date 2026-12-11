-- deploylens lock order, on top of 20261210180000_deploylens_capacity_fixes.sql (which stays as it
-- was applied).
--   * scan.release_scan: the refund took the client and network quota_day rows with ONE
--     `ip_key in (...)` update, which locks them in whatever order the index returns them. A
--     concurrent scan_begin locks the client row first and the network row later, so the two could
--     wait for each other (deadlock). Now two UPDATEs: client row first, then the network row,
--     then target and global, the order scan_begin uses. The second quota update is skipped when
--     the network key is null or equals the client key.
--   * public.scan_begin: no longer calls scan_maintenance() on ~2% of calls. That call took other
--     clients' quota rows, target rows and global_day (holding global_day through the purge
--     DELETEs) BEFORE the caller's own quota row, the reverse of every other path, and caused lock
--     waits that surfaced as 5 s lock_timeout 503s under load. Otherwise identical to the
--     definition it replaces.
--   * public.scan_release_abandoned(): NEW. Frees at most ONE scan that started more than 5 minutes
--     ago and never reported back, in its own transaction: request row, then release_scan (client,
--     network, target, global), the same order scan_finish uses. It is how abandoned scans get
--     released now, because scan_begin has no expiry and the counters are per UTC day:
--       - the app calls it on ~2% of scan requests (separate call, never inside scan_begin), and
--       - /api/maintenance (daily keepalive) calls it in a loop before scan_maintenance.
--     A partial index keeps its lookup cheap.
--   * public.scan_maintenance(): same signature and return keys, but PURGE ONLY. It no longer
--     releases abandoned scans (several rows in one transaction took locks in a different order per
--     row and held global_day through the purge). The 'abandoned' count is always 0 here; the app
--     reports the number it freed through scan_release_abandoned instead. Compatibility: the
--     previous app version calls scan_maintenance() expecting it to free abandoned scans too, and
--     its scan_begin no longer does either after this migration, so a web rollback leaves abandoned
--     scans spent until the UTC day rolls over (the purge itself keeps working).
set local lock_timeout = '5s';

-- Give a scan's slots back in scan_begin's order: client -> network -> target -> global.
create or replace function scan.release_scan(
  p_ip_key text, p_wide_key text, p_host text, p_target_counted boolean, p_created timestamptz
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_day date := (p_created at time zone 'utc')::date;
begin
  update scan.quota_day q set scans = q.scans - 1
   where q.day = v_day and q.scans > 0 and q.ip_key = p_ip_key;
  if p_wide_key is not null and p_wide_key <> p_ip_key then
    update scan.quota_day q set scans = q.scans - 1
     where q.day = v_day and q.scans > 0 and q.ip_key = p_wide_key;
  end if;
  if p_target_counted then
    update scan.target_day t set scans = t.scans - 1
     where t.target_key = p_host and t.day = v_day and t.scans > 0;
  end if;
  update scan.global_day g set scans = g.scans - 1 where g.day = v_day and g.scans > 0;
end;
$$;
revoke all on function scan.release_scan(text, text, text, boolean, timestamptz)
  from public, anon, authenticated;

create index scan_request_open_idx on scan.scan_request (created_at) where status is null;

-- ---------------------------------------------------------------------------------------------
-- scan_begin(): same signature and behaviour as 20261210180000, minus the random maintenance call.
-- ---------------------------------------------------------------------------------------------
create or replace function public.scan_begin(
  p_ip_key            text,
  p_wide_key          text,
  p_host              text,
  p_mode              text,
  p_daily_limit       int,
  p_wide_limit        int,
  p_req_ceiling       int,
  p_global_cap        int,
  p_cache_ttl_sec     int,
  p_target_cap        int     default 0,
  p_target_exempt     boolean default false,
  p_popular_ttl_sec   int     default 0,
  p_stale_max_sec     int     default 0
)
returns jsonb
language plpgsql
security definer
set search_path = ''
set lock_timeout = '5s'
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
  v_distinct int;
  v_net      int;
  v_tcap     int := least(greatest(coalesce(p_target_cap, 0), 0), 100000);
  v_apply    boolean := false;
  v_capped   boolean := false;
  v_stale    jsonb;
  v_stale_at timestamptz;
  v_loaded   boolean := false;
  v_have     boolean := false;
  v_counted  boolean := false;
  v_trickle  boolean := false;
  v_id       uuid;
begin
  if p_ip_key is null or length(p_ip_key) < 16 or p_wide_key is null or length(p_wide_key) < 16
     or p_wide_key = p_ip_key then
    raise exception 'ip_key and wide_key required' using errcode = '22023';
  end if;
  v_apply := v_tcap > 0 and not coalesce(p_target_exempt, false);

  -- 1. count the request under a row lock
  insert into scan.quota_day as q (ip_key, day, scans, requests)
  values (p_ip_key, v_day, 0, 1)
  on conflict (ip_key, day) do update set requests = q.requests + 1
  returning q.requests, q.scans into v_requests, v_scans;

  -- 2. request ceiling
  if v_requests > p_req_ceiling then
    return jsonb_build_object('decision', 'request_ceiling', 'retry_after', v_retry);
  end if;

  -- 3. cache hit: no scan spent
  if p_cache_ttl_sec > 0 then
    select c.report, c.created_at into v_report, v_cached
      from scan.scan_cache c
     where c.host = p_host and c.mode = p_mode
       and c.created_at > v_now - make_interval(secs => p_cache_ttl_sec);
    if found then
      return jsonb_build_object('decision', 'cache_hit', 'report', v_report,
                                'cached_at', v_cached, 'retry_after', 0);
    end if;
    -- A popular target (3 or more different networks live-scanned it in the last hour) keeps its
    -- report for the longer lifetime. The report is only read when that applies.
    if coalesce(p_popular_ttl_sec, 0) > p_cache_ttl_sec then
      perform 1 from scan.scan_cache c
       where c.host = p_host and c.mode = p_mode
         and c.created_at > v_now - make_interval(secs => p_popular_ttl_sec);
      if found then
        select count(distinct s.wide_key) into v_distinct
          from scan.scan_request s
         where s.host = p_host and s.mode = p_mode and s.created_at > v_now - interval '1 hour'
           and (s.status is null or s.status = 200);
        if v_distinct >= 3 then
          select c.report, c.created_at into v_report, v_cached
            from scan.scan_cache c
           where c.host = p_host and c.mode = p_mode
             and c.created_at > v_now - make_interval(secs => p_popular_ttl_sec);
          if found then
            return jsonb_build_object('decision', 'cache_hit', 'report', v_report,
                                      'cached_at', v_cached, 'retry_after', 0);
          end if;
        end if;
      end if;
    end if;
  end if;

  -- 3b. a target already at its daily cap: a stored report newer than 60 minutes is the answer;
  --     an older one is kept for the refusals and the trickle below.
  if v_apply then
    select (t.scans >= v_tcap) into v_capped
      from scan.target_day t where t.target_key = p_host and t.day = v_day;
    v_capped := coalesce(v_capped, false);
    if v_capped and coalesce(p_stale_max_sec, 0) > 0 then
      select c.report, c.created_at into v_stale, v_stale_at
        from scan.scan_cache c
       where c.host = p_host and c.mode = p_mode
         and c.created_at > v_now - make_interval(secs => p_stale_max_sec);
      v_have := found;
      v_loaded := true;
      if v_have and v_stale_at > v_now - interval '60 minutes' then
        return jsonb_build_object('decision', 'target_cap', 'report', v_stale,
                                  'cached_at', v_stale_at, 'retry_after', v_retry);
      end if;
    end if;
  end if;

  -- 4. per-client daily scans (a capped target still gets its free stale report)
  if v_scans >= p_daily_limit then
    if v_have then
      return jsonb_build_object('decision', 'target_cap', 'report', v_stale,
                                'cached_at', v_stale_at, 'retry_after', v_retry);
    end if;
    return jsonb_build_object('decision', 'daily_limit', 'retry_after', v_retry);
  end if;

  -- 5. per-network daily scans (the wider bucket)
  insert into scan.quota_day as q (ip_key, day, scans, requests)
  values (p_wide_key, v_day, 0, 1)
  on conflict (ip_key, day) do update set requests = q.requests + 1
  returning q.scans into v_wide;
  if v_wide >= p_wide_limit then
    if v_have then
      return jsonb_build_object('decision', 'target_cap', 'report', v_stale,
                                'cached_at', v_stale_at, 'retry_after', v_retry);
    end if;
    return jsonb_build_object('decision', 'daily_limit', 'retry_after', v_retry);
  end if;

  -- 6. per-target limits (example targets are exempt)
  if v_apply then
    -- One network may take at most 3 live scans of one target per UTC day.
    select count(*) into v_net
      from scan.scan_request s
     where s.host = p_host and s.mode = p_mode and s.wide_key = p_wide_key
       and s.created_at >= (v_day::timestamp at time zone 'utc')
       and (s.status is null or s.status = 200);
    if v_net >= 3 then
      if not v_loaded and coalesce(p_stale_max_sec, 0) > 0 then
        select c.report, c.created_at into v_stale, v_stale_at
          from scan.scan_cache c
         where c.host = p_host and c.mode = p_mode
           and c.created_at > v_now - make_interval(secs => p_stale_max_sec);
        v_have := found;
        v_loaded := true;
      end if;
      if v_have then
        return jsonb_build_object('decision', 'target_cap', 'report', v_stale,
                                  'cached_at', v_stale_at, 'retry_after', v_retry);
      end if;
      return jsonb_build_object('decision', 'target_cap', 'retry_after', v_retry);
    end if;

    -- The daily counter: one UPDATE on a locked row, so two requests cannot both take the last slot.
    insert into scan.target_day (target_key, day, scans) values (p_host, v_day, 0)
    on conflict (target_key, day) do nothing;
    update scan.target_day t set scans = t.scans + 1
     where t.target_key = p_host and t.day = v_day and t.scans < v_tcap;
    if found then
      v_counted := true;
    else
      -- Capped. Once the newest report is older than 60 minutes ONE live home-page scan per hour
      -- is let through (the trickle), so the target's owner still sees a recent report.
      if not v_loaded and coalesce(p_stale_max_sec, 0) > 0 then
        select c.report, c.created_at into v_stale, v_stale_at
          from scan.scan_cache c
         where c.host = p_host and c.mode = p_mode
           and c.created_at > v_now - make_interval(secs => p_stale_max_sec);
        v_have := found;
        v_loaded := true;
      end if;
      if coalesce(p_stale_max_sec, 0) > 0 and (not v_have or v_stale_at <= v_now - interval '60 minutes') then
        update scan.target_day t set last_trickle_at = v_now
         where t.target_key = p_host and t.day = v_day
           and (t.last_trickle_at is null or t.last_trickle_at < v_now - interval '1 hour');
        if found then
          v_trickle := true;
        end if;
      end if;
      if not v_trickle then
        if v_have then
          return jsonb_build_object('decision', 'target_cap', 'report', v_stale,
                                    'cached_at', v_stale_at, 'retry_after', v_retry);
        end if;
        return jsonb_build_object('decision', 'target_cap', 'retry_after', v_retry);
      end if;
    end if;
  end if;

  -- 7. global cap
  insert into scan.global_day (day, scans) values (v_day, 0) on conflict (day) do nothing;
  update scan.global_day g set scans = g.scans + 1 where g.day = v_day and g.scans < p_global_cap;
  if not found then
    if v_counted then
      update scan.target_day t set scans = t.scans - 1 where t.target_key = p_host and t.day = v_day;
    end if;
    if v_trickle then
      update scan.target_day t set last_trickle_at = null where t.target_key = p_host and t.day = v_day;
    end if;
    return jsonb_build_object('decision', 'global_cap', 'retry_after', v_retry);
  end if;

  -- 8. spend the scan on both buckets and log it
  update scan.quota_day q set scans = q.scans + 1
   where q.day = v_day and q.ip_key in (p_ip_key, p_wide_key);
  insert into scan.scan_request (host, mode, ip_key, wide_key, target_counted)
  values (p_host, p_mode, p_ip_key, p_wide_key, v_counted)
  returning id into v_id;

  return jsonb_build_object('decision', 'allowed', 'scan_id', v_id, 'retry_after', 0);
end;
$$;

revoke all on function public.scan_begin(text, text, text, text, int, int, int, int, int, int, boolean, int, int)
  from public, anon, authenticated;
grant execute on function public.scan_begin(text, text, text, text, int, int, int, int, int, int, boolean, int, int)
  to service_role;

-- ---------------------------------------------------------------------------------------------
-- scan_release_abandoned(): free ONE abandoned scan (oldest first), like scan_finish does for a refund.
-- ---------------------------------------------------------------------------------------------
create function public.scan_release_abandoned()
returns jsonb
language plpgsql
security definer
set search_path = ''
set lock_timeout = '5s'
as $$
declare
  r record;
begin
  select s.id, s.host, s.ip_key, s.wide_key, s.target_counted, s.created_at into r
    from scan.scan_request s
   where s.status is null and s.created_at < now() - interval '5 minutes'
   order by s.created_at
   limit 1
   for update skip locked;
  if not found then
    return jsonb_build_object('released', false);
  end if;
  update scan.scan_request s set status = 0, code = 'ABANDONED' where s.id = r.id;
  perform scan.release_scan(r.ip_key, r.wide_key, r.host, r.target_counted, r.created_at);
  return jsonb_build_object('released', true);
end;
$$;
revoke all on function public.scan_release_abandoned() from public, anon, authenticated;
grant execute on function public.scan_release_abandoned() to service_role;

-- ---------------------------------------------------------------------------------------------
-- scan_maintenance(): purge only (see the header). Same signature and return keys.
-- ---------------------------------------------------------------------------------------------
create or replace function public.scan_maintenance()
returns jsonb
language plpgsql
security definer
set search_path = ''
set lock_timeout = '5s'
as $$
declare
  v_today date := (now() at time zone 'utc')::date;
  v_quota int;
  v_global int;
  v_requests int;
  v_cache int;
  v_shared int;
  v_target int;
  v_interest int;
begin
  delete from scan.quota_day where day < v_today - 1;
  get diagnostics v_quota = row_count;
  delete from scan.global_day where day < v_today - 7;
  get diagnostics v_global = row_count;
  delete from scan.target_day where day < v_today - 1;
  get diagnostics v_target = row_count;
  delete from scan.interest_day where day < v_today - 90;
  get diagnostics v_interest = row_count;
  delete from scan.scan_request where created_at < now() - interval '14 days';
  get diagnostics v_requests = row_count;
  -- Cache rows are served only inside their TTL (at most a day) or as a stale answer for a capped
  -- target; keep them 2 days.
  delete from scan.scan_cache where created_at < now() - interval '2 days';
  get diagnostics v_cache = row_count;
  -- Shared reports are public for 30 days at most.
  delete from scan.shared_report where expires_at <= now();
  get diagnostics v_shared = row_count;
  return jsonb_build_object(
    'abandoned', 0, 'quota_day', v_quota, 'global_day', v_global,
    'target_day', v_target, 'interest_day', v_interest,
    'scan_request', v_requests, 'scan_cache', v_cache, 'shared_report', v_shared
  );
end;
$$;
revoke all on function public.scan_maintenance() from public, anon, authenticated;
grant execute on function public.scan_maintenance() to service_role;
