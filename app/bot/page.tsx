import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import { BOT_USER_AGENT, CONTACT_EMAIL, CONTACT_MAILTO } from '@/lib/site';
import { A, Code, H2, L, LegalPage, P, Pre } from '@/components/legal/LegalKit';

const PAGE = {
  title: 'ShipbadgeBot',
  description:
    'ShipbadgeBot runs read-only scans on request and refreshes the scanner’s example sites daily. Learn how to opt out.',
  path: '/bot',
};

export const metadata = pageMetadata(PAGE);

export default function BotPage() {
  return (
    <LegalPage eyebrow="Shipbadge scanner" title="About ShipbadgeBot" headingId="dl-bot-heading">
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <P>
        ShipbadgeBot is the scanner behind <L to="/scan">Shipbadge</L>. You can identify its
        requests in your server logs by this user agent:
      </P>
      <div style={{ marginTop: 12 }}>
        <Code>{BOT_USER_AGENT}</Code>
      </div>

      <H2>What it does</H2>
      <P>
        Scans are read-only and send only GET requests, for public pages and scripts and for a short
        list of commonly exposed files such as <Code>/.env</Code>, <Code>/.git/HEAD</Code> and{' '}
        <Code>/health</Code>. ShipbadgeBot does not run exploits, submit forms, or log in with user
        credentials.
      </P>

      <H2>When it runs</H2>
      <P>
        ShipbadgeBot scans a specific URL when a person or agent requests it. The only exception is
        a scheduled daily refresh of the example sites listed on the <L to="/scan">scan page</L>.
      </P>

      <H2>robots.txt and opting out</H2>
      <P>
        ShipbadgeBot reads <Code>robots.txt</Code> first. If your site disallows ShipbadgeBot (or
        all crawlers) for the page being scanned, the scan stops and nothing is reported. If
        robots.txt can&apos;t be fetched within a few seconds, the scan proceeds. The checks for
        commonly exposed files do not follow per-path robots rules, because finding those files is
        the point of a security scan. To opt out entirely, add a ShipbadgeBot group with a full{' '}
        <Code>Disallow</Code> to your robots.txt:
      </P>
      <Pre>{'User-agent: ShipbadgeBot\nDisallow: /'}</Pre>
      <P gapTop>
        A blanket <Code>User-agent: *</Code> with <Code>Disallow: /</Code> stops scans too.
      </P>

      <H2>Report abuse</H2>
      <P>
        To report abuse, request an opt-out or ask about a scan, email{' '}
        <A href={CONTACT_MAILTO}>{CONTACT_EMAIL}</A>. Only scan sites you own or are authorized to
        test. See <L to="/acceptable-use">Acceptable Use</L>.
      </P>
    </LegalPage>
  );
}
