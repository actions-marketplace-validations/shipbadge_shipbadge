import { describe, it, expect } from 'vitest';
import { parseRobotsRules, robotsAllows } from '../lib/scanner/fetcher';
import { SCANNER_USER_AGENT } from '../lib/scanner/identity';

const allowed = (robots: string, path: string, ua = SCANNER_USER_AGENT) =>
  robotsAllows(parseRobotsRules(robots, ua), path);

describe('robots.txt (RFC 9309)', () => {
  it('consecutive User-agent lines form one group: DeploylensBot + GPTBot sharing Disallow: / blocks DeploylensBot', () => {
    const txt = 'User-agent: DeploylensBot\nUser-agent: GPTBot\nDisallow: /\n';
    expect(allowed(txt, '/')).toBe(false);
    expect(allowed(txt, '/anything')).toBe(false);
    // A blank line / comment between the agent lines does not split the group.
    expect(
      allowed('User-agent: GPTBot\n\n# note\nUser-agent: DeploylensBot\nDisallow: /x\n', '/x/y'),
    ).toBe(false);
  });

  it('a new User-agent line AFTER rules starts a new group', () => {
    const txt = 'User-agent: GPTBot\nDisallow: /\nUser-agent: DeploylensBot\nAllow: /\n';
    expect(allowed(txt, '/')).toBe(true);
  });

  it('Disallow: /* and Disallow: / block the root', () => {
    expect(allowed('User-agent: *\nDisallow: /*\n', '/')).toBe(false);
    expect(allowed('User-agent: *\nDisallow: /\n', '/')).toBe(false);
    expect(allowed('User-agent: DeploylensBot\nDisallow: /*\n', '/')).toBe(false);
  });

  it('a DeploylensBot group (case-insensitive) takes precedence over *', () => {
    const txt = 'User-agent: *\nDisallow: /\n\nUser-agent: deploylensbot\nDisallow: /private\n';
    expect(allowed(txt, '/public')).toBe(true);
    expect(allowed(txt, '/private/x')).toBe(false);
    const reverse = 'User-agent: *\nAllow: /\n\nUser-agent: DEPLOYLENSBOT\nDisallow: /\n';
    expect(allowed(reverse, '/')).toBe(false);
    // Other bots' groups are ignored; * applies when nobody names us.
    expect(allowed('User-agent: GPTBot\nDisallow: /\n', '/')).toBe(true);
    expect(allowed('User-agent: GPTBot\nDisallow: /\nUser-agent: *\nDisallow: /a\n', '/b')).toBe(
      true,
    );
    expect(allowed('User-agent: GPTBot\nDisallow: /\nUser-agent: *\nDisallow: /a\n', '/a')).toBe(
      false,
    );
  });

  it('supports * wildcards and the $ anchor', () => {
    const txt = 'User-agent: *\nDisallow: /*.json$\nDisallow: /tmp*/cache\n';
    expect(allowed(txt, '/data.json')).toBe(false);
    expect(allowed(txt, '/data.json?x=1')).toBe(true); // $ anchors the end of path+query
    expect(allowed(txt, '/data.jsonl')).toBe(true);
    expect(allowed(txt, '/tmp123/cache')).toBe(false);
    expect(allowed(txt, '/other')).toBe(true);
  });

  it('longest match wins between Allow and Disallow; Allow wins ties', () => {
    const txt = 'User-agent: *\nDisallow: /docs\nAllow: /docs/public\n';
    expect(allowed(txt, '/docs/private')).toBe(false);
    expect(allowed(txt, '/docs/public/page')).toBe(true);
    expect(allowed('User-agent: *\nDisallow: /page\nAllow: /page\n', '/page')).toBe(true);
    expect(allowed('User-agent: *\nAllow: /page\nDisallow: /page\n', '/page')).toBe(true);
    expect(allowed('User-agent: *\nDisallow: /a/b\nAllow: /a\n', '/a/b/c')).toBe(false);
  });

  it('an empty Disallow allows everything; no robots rules or no matching rule allows', () => {
    expect(allowed('User-agent: *\nDisallow:\n', '/')).toBe(true);
    expect(allowed('User-agent: DeploylensBot\nDisallow:\n', '/anything')).toBe(true);
    expect(allowed('', '/')).toBe(true);
    expect(allowed('User-agent: *\nDisallow: /admin\n', '/')).toBe(true);
  });

  it('ignores comments, unknown directives and CRLF', () => {
    const txt =
      'User-agent: * # all\r\nCrawl-delay: 5\r\nSitemap: https://x/s.xml\r\nDisallow: /secret # hidden\r\n';
    expect(allowed(txt, '/secret/1')).toBe(false);
    expect(allowed(txt, '/ok')).toBe(true);
  });

  it('matches on the product token of any user agent string', () => {
    expect(allowed('User-agent: DeploylensBot\nDisallow: /\n', '/', 'DeploylensBot/1.0')).toBe(
      false,
    );
  });
});
