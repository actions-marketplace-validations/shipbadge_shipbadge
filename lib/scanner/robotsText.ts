/**
 * robots.txt parsing shared by the fetcher (the scan gate) and the AI-readiness rule (per-bot
 * policy), plus a small store of the robots.txt text the fetcher already downloaded, so the rule
 * can reuse it without another request. Pure: no network, no `server-only` dependency.
 */

export interface RobotsRule {
  allow: boolean;
  pattern: string;
}

export interface RobotsGroup {
  /** Lower-cased user-agent tokens of one group (consecutive User-agent lines share the rules). */
  agents: string[];
  rules: RobotsRule[];
}

/** Split robots.txt into groups per RFC 9309. Empty Allow/Disallow values are ignored. */
export function parseRobotsGroups(robotsTxt: string): RobotsGroup[] {
  const groups: RobotsGroup[] = [];
  let current: RobotsGroup | null = null;
  let collectingAgents = false;

  for (const rawLine of robotsTxt.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const colon = line.indexOf(':');
    if (colon < 0) continue;
    const directive = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (directive === 'user-agent') {
      if (!current || !collectingAgents) {
        current = { agents: [], rules: [] };
        groups.push(current);
      }
      current.agents.push(value.toLowerCase());
      collectingAgents = true;
    } else if (directive === 'allow' || directive === 'disallow') {
      collectingAgents = false;
      if (current && value) current.rules.push({ allow: directive === 'allow', pattern: value });
    }
  }
  return groups;
}

/** `*` matches any run of characters, a trailing `$` anchors the end; otherwise a prefix match. */
function patternToRegExp(pattern: string): RegExp {
  const anchored = pattern.endsWith('$');
  const body = anchored ? pattern.slice(0, -1) : pattern;
  const source = body
    .split('*')
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  return new RegExp(`^${source}${anchored ? '$' : ''}`);
}

/** The longest matching rule wins; Allow wins a tie; no matching rule means allowed. */
export function robotsAllows(rules: RobotsRule[], path: string): boolean {
  let best: RobotsRule | null = null;
  for (const rule of rules) {
    if (!patternToRegExp(rule.pattern).test(path)) continue;
    if (
      !best ||
      rule.pattern.length > best.pattern.length ||
      (rule.pattern.length === best.pattern.length && rule.allow && !best.allow)
    ) {
      best = rule;
    }
  }
  return best ? best.allow : true;
}

/** `Sitemap:` URLs listed in robots.txt, in order. */
export function robotsSitemaps(robotsTxt: string): string[] {
  const out: string[] = [];
  for (const rawLine of robotsTxt.split(/\r?\n/)) {
    const m = /^\s*sitemap\s*:\s*(\S+)/i.exec(rawLine.replace(/#.*$/, ''));
    if (m) out.push(m[1]);
  }
  return out;
}

/** Download-time store of robots.txt text per origin (null = the site has none). */
const robotsTextStore = new Map<string, { text: string | null; expiresAt: number }>();

export function rememberRobotsText(origin: string, text: string | null, ttlMs: number): void {
  robotsTextStore.set(origin, { text, expiresAt: Date.now() + ttlMs });
}

/** undefined = never fetched (or it timed out), null = no robots.txt, string = its text. */
export function recallRobotsText(origin: string): string | null | undefined {
  const hit = robotsTextStore.get(origin);
  if (!hit) return undefined;
  if (hit.expiresAt <= Date.now()) {
    robotsTextStore.delete(origin);
    return undefined;
  }
  return hit.text;
}

export function clearRobotsText(): void {
  robotsTextStore.clear();
}
