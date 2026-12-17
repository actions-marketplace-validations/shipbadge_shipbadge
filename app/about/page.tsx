import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import { scansADay } from '@/lib/limits';
import {
  CONTACT_EMAIL,
  CONTACT_MAILTO,
  CONTACT_URL,
  REPO_URL,
  SITE_URL,
  X_HANDLE,
  X_URL,
} from '@/lib/site';
import { A, Code, H2, L, LegalPage, P, UL } from '@/components/legal/LegalKit';

const PAGE = {
  title: 'About',
  description:
    'Shipbadge is a free, passive, read-only security scan for AI-built apps: a security score and an AI-ready score, with a fix for every finding. No signup.',
  path: '/about',
};

export const metadata = pageMetadata(PAGE);

export default function AboutPage() {
  return (
    <LegalPage eyebrow="About" title="About Shipbadge" headingId="dl-about-heading">
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <P>
        Shipbadge is a free, passive, read-only security scan for AI-built apps. Paste the URL of a
        public site and you get a security score and an AI-ready score, with a fix for every
        finding. There is no signup, no account and no payment.
      </P>

      <H2>What it looks for</H2>
      <P>
        Exposed secrets in client-side scripts, commonly exposed files such as <Code>/.env</Code>{' '}
        and <Code>/.git/HEAD</Code>, health and debug pages, security headers, cookies, TLS and
        certificates. The AI-ready score covers how AI crawlers and agents can read the site, such
        as the robots.txt policy for AI crawlers, <Code>llms.txt</Code>, the sitemap and structured
        data. <L to="/methodology">How scoring works</L> lists every check and what it costs.
      </P>

      <H2>Where you can run it</H2>
      <UL>
        <li>
          On the web: paste a URL on the <L to="/scan">scanner</L>.
        </li>
        <li>
          In a terminal: <Code>npx shipbadge &lt;url&gt;</Code>.
        </li>
        <li>
          In CI: the GitHub Action <Code>shipbadge/shipbadge@v1</Code>.
        </li>
        <li>
          In a coding agent: the MCP server at <Code>{`${SITE_URL}/api/mcp`}</Code> (MCP registry
          name <Code>com.shipbadge/shipbadge</Code>).
        </li>
      </UL>
      <P gapTop>
        All of them run the same free quick scan, limited to {scansADay()} per IP address by
        default. Setup for each is in the <L to="/docs">docs</L>.
      </P>

      <H2>How it scans</H2>
      <P>
        Scans are read-only and send only GET requests: no exploits, no form submissions and no
        logins with user credentials. The scanner, <L to="/bot">ShipbadgeBot</L>, runs when a person
        or an agent asks for a specific URL, plus a scheduled daily refresh of the example sites on
        the scan page, and it reads robots.txt first. Only scan sites you own or are authorized to
        test (see <L to="/acceptable-use">Acceptable Use</L>).
      </P>

      <H2>Contact</H2>
      <UL>
        <li>
          Questions and issues: <A href={CONTACT_URL}>{CONTACT_URL}</A>
        </li>
        <li>
          Private matters, such as privacy requests and security reports:{' '}
          <A href={CONTACT_MAILTO}>{CONTACT_EMAIL}</A>
        </li>
        <li>
          Shipbadge on X: <A href={X_URL}>{X_HANDLE}</A>
        </li>
        <li>
          Public repository: <A href={REPO_URL}>{REPO_URL}</A>
        </li>
      </UL>
    </LegalPage>
  );
}
