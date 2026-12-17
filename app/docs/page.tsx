import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import { scansADay } from '@/lib/limits';
import { NPM_URL, REPO_URL, SITE_URL } from '@/lib/site';
import { A, Code, H2, L, LegalPage, P, Pre, UL } from '@/components/legal/LegalKit';

const PAGE = {
  title: 'Docs',
  description:
    'Run the free Shipbadge scan from the web, the CLI (npx shipbadge), the GitHub Action (shipbadge/shipbadge@v1), the MCP server or the HTTP API.',
  path: '/docs',
};

export const metadata = pageMetadata(PAGE);

const MCP_URL = `${SITE_URL}/api/mcp`;

const ACTION_YAML = `- uses: shipbadge/shipbadge@v1
  with:
    url: https://staging.your-app.example
    fail-on: high # critical, high, medium, low or none`;

const MCP_JSON = `{ "mcpServers": { "shipbadge": { "type": "http", "url": "${MCP_URL}" } } }`;

const CURL = `curl -X POST ${SITE_URL}/api/scan \\
  -H "content-type: application/json" \\
  -d '{"url":"https://staging.your-app.example"}'`;

export default function DocsPage() {
  return (
    <LegalPage eyebrow="Docs" title="Shipbadge docs" headingId="dl-docs-heading">
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <P>
        The same free, passive quick scan runs from the web, a terminal, CI or a coding agent. Each
        returns a security score, an AI-ready score and a fix for every finding. No signup and no
        API key. All of them share one limit: {scansADay()} per IP address by default, and a recent
        report of the same home page is returned without using a scan.
      </P>

      <H2>Web</H2>
      <P>
        Paste a URL on the <L to="/scan">scanner</L>.
      </P>

      <H2>CLI</H2>
      <P>
        The <A href={NPM_URL}>npm package shipbadge</A>. No dependencies; Node 18 or newer.
      </P>
      <Pre>{'npx shipbadge https://staging.your-app.example --fail-on high'}</Pre>
      <P gapTop>
        Options: <Code>--json</Code>, <Code>--fail-on critical|high|medium|low|none</Code> (default{' '}
        <Code>high</Code>), <Code>--api &lt;url&gt;</Code>, <Code>--allow-stale</Code>. Exit codes:{' '}
        <Code>0</Code> ok, <Code>1</Code> a finding at or above <Code>--fail-on</Code>,{' '}
        <Code>2</Code> usage or network error, <Code>3</Code> rate limited, the site&apos;s daily
        scan limit, or only a stale stored result available, <Code>4</Code> unexpected internal
        error. Private and local addresses are refused, and the CLI exits <Code>2</Code> with a
        message saying so.
      </P>

      <H2>GitHub Action</H2>
      <Pre>{ACTION_YAML}</Pre>
      <P gapTop>
        Inputs: <Code>url</Code> (required), <Code>fail-on</Code> (default <Code>high</Code>),{' '}
        <Code>allow-stale</Code> (default <Code>false</Code>), <Code>api</Code>. Output:{' '}
        <Code>score</Code> (security score, 0-100) and <Code>ai-score</Code> (AI-ready score, 0-100,
        when the report has one). GitHub-hosted runners share IP addresses, so on a rate limit the
        action warns instead of failing the job.
      </P>

      <H2>MCP server</H2>
      <P>
        A remote MCP server (Streamable HTTP, no authentication) at <Code>{MCP_URL}</Code>, listed
        in the MCP registry as <Code>com.shipbadge/shipbadge</Code>. Tools: <Code>scan_site</Code> (
        <Code>{'{url}'}</Code>) and <Code>explain_check</Code> (<Code>{'{check}'}</Code>).
      </P>
      <Pre>{`claude mcp add --transport http shipbadge ${MCP_URL}`}</Pre>
      <P gapTop>
        Cursor (<Code>.cursor/mcp.json</Code>) or VS Code (<Code>.mcp.json</Code>):
      </P>
      <Pre>{MCP_JSON}</Pre>
      <P gapTop>
        Discovery: <A href="/.well-known/mcp.json">/.well-known/mcp.json</A> and the server card at{' '}
        <A href="/api/mcp/server-card">/api/mcp/server-card</A>.
      </P>
      <P gapTop>
        Private and local addresses are refused. Sent with a scheme, such as{' '}
        <Code>http://localhost:3000</Code> or <Code>http://10.0.0.1</Code>, they are stopped by the
        firewall with an HTML HTTP 403 before they reach the MCP server, so that answer is not
        JSON-RPC. A bare <Code>localhost</Code> gets a normal tool error.
      </P>

      <H2>HTTP API</H2>
      <Pre>{CURL}</Pre>
      <P gapTop>
        Errors are JSON with a <Code>code</Code>, such as <Code>RATE_LIMITED</Code> (429, with{' '}
        <Code>Retry-After</Code>).
      </P>
      <UL>
        <li>
          <A href="/openapi.json">/openapi.json</A>: the OpenAPI spec
        </li>
        <li>
          <A href="/llms.txt">/llms.txt</A> and <A href="/llms-full.txt">/llms-full.txt</A>:
          plain-text docs for AI agents
        </li>
      </UL>

      <H2>More</H2>
      <UL>
        <li>
          <L to="/methodology">How scoring works</L>: every check and what it costs
        </li>
        <li>
          <L to="/bot">ShipbadgeBot</L>: what the scanner sends and how to opt out
        </li>
        <li>
          <L to="/about">About Shipbadge</L> and how to get in touch
        </li>
        <li>
          Source and README: <A href={REPO_URL}>{REPO_URL}</A>
        </li>
      </UL>
    </LegalPage>
  );
}
