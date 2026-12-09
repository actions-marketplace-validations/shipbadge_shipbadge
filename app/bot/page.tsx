import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import { BOT_USER_AGENT, CONTACT_URL } from '@/lib/site';
import { A, Code, H2, L, LegalPage, P, Pre } from '@/components/legal/LegalKit';

const PAGE = {
  title: 'DeploylensBot',
  description:
    'DeploylensBot is the passive, read-only scanner behind Deploylens. It only scans when a user or agent asks, and it honors robots.txt.',
  path: '/bot',
};

export const metadata = pageMetadata(PAGE);

export default function BotPage() {
  return (
    <LegalPage eyebrow="Deploylens scanner" title="About DeploylensBot" headingId="dl-bot-heading">
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <P>
        DeploylensBot is the scanner behind <L to="/scan">Deploylens</L>. If you see it in your
        server logs, someone asked Deploylens to check your site. Its requests identify themselves
        with this user agent:
      </P>
      <div style={{ marginTop: 12 }}>
        <Code>{BOT_USER_AGENT}</Code>
      </div>

      <H2>What it does</H2>
      <P>
        Scans are read-only and send only GET requests, for public pages and scripts and for a short
        list of commonly exposed files such as <Code>/.env</Code>, <Code>/.git/HEAD</Code> and{' '}
        <Code>/health</Code>. DeploylensBot does not run exploits, submit forms, or log in with user
        credentials.
      </P>

      <H2>When it runs</H2>
      <P>
        DeploylensBot never crawls on its own. It scans a site only when a person using the
        Deploylens scanner or an AI agent calling the Deploylens API requests that specific URL.
      </P>

      <H2>robots.txt and opting out</H2>
      <P>
        DeploylensBot reads <Code>robots.txt</Code> first. If your site disallows DeploylensBot (or
        all crawlers) for the page being scanned, the scan stops and nothing is reported. If
        robots.txt can&apos;t be fetched within a few seconds, the scan proceeds. The checks for
        commonly exposed files do not follow per-path robots rules, because finding those files is
        the point of a security scan. To opt out entirely, add a DeploylensBot group with a full{' '}
        <Code>Disallow</Code> to your robots.txt:
      </P>
      <Pre>{'User-agent: DeploylensBot\nDisallow: /'}</Pre>
      <P gapTop>
        A group for the old name, <Code>User-agent: [removed]</Code>, is still honoured, so sites
        that opted out under that name stay opted out. A blanket <Code>User-agent: *</Code> with{' '}
        <Code>Disallow: /</Code> stops scans too.
      </P>

      <H2>Report abuse</H2>
      <P>
        If you think DeploylensBot scanned a site it should not have, or you want to ask about a
        scan, open an issue at <A href={CONTACT_URL}>{CONTACT_URL}</A>. Only scan sites you own or
        are authorized to test. See <L to="/acceptable-use">Acceptable Use</L>.
      </P>
    </LegalPage>
  );
}
