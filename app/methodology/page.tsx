import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import { A, Code, H2, L, LegalPage, P, UL } from '@/components/legal/LegalKit';
import { CheckList, FactList, Toc } from '@/components/methodology/MethodologyParts';
import { CONTACT_URL, LAST_UPDATED_DEC_10 } from '@/lib/site';
import { CHECK_GROUPS } from '@/lib/scanner/checkCatalog';
import { SEVERITY_PENALTY, TRUST_SCORE_CAPS, NO_PENALTY_RULES } from '@/lib/scanner/scoring';
import {
  AI_LABELS,
  AI_PATHS,
  AI_WEIGHTS,
  AI_QUICK_MAX_PROBES,
} from '@/lib/scanner/rules/aiReadiness';
import { BADGE_MIN_SCORE } from '@/lib/badge/eligibility';
import { BADGE_TTL_SEC } from '@/lib/server/badge';
import { scoreToGrade, gradeLabel, type ExposureGrade } from '@/lib/ui/grade';

const PAGE = {
  title: 'How scoring works',
  description:
    'Every Shipbadge check, how the 0-100 security score and the AI-ready score are computed, the badge rules, and the safety model: passive, GET-only, robots.txt first.',
  path: '/methodology',
};

export const metadata = pageMetadata(PAGE);

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;

const TRUST_NAMES: Record<string, string> = {
  'tls.cert_expired': 'Expired certificate',
  'tls.cert_untrusted': 'Untrusted certificate',
  'tls.cert_not_yet_valid': 'Certificate not yet valid',
  'tls.cert_hostname_mismatch': 'Hostname mismatch',
  'tls.cert_rejected': 'Certificate rejected',
};

/** Lowest score of each letter grade, found by asking the grading function itself. */
function gradeBands(): { grade: ExposureGrade; from: number }[] {
  const out: { grade: ExposureGrade; from: number }[] = [];
  for (let s = 0; s <= 100; s++) {
    const g = scoreToGrade(s);
    if (!out.some((o) => o.grade === g)) out.push({ grade: g, from: s });
  }
  return out.reverse();
}

const aiTotal = Object.values(AI_WEIGHTS).reduce((a, b) => a + b, 0);

export default function MethodologyPage() {
  const badgeDays = Math.round(BADGE_TTL_SEC / 86_400);
  return (
    <LegalPage
      eyebrow="Methodology"
      title="How scoring works"
      headingId="dl-methodology-heading"
      updated={LAST_UPDATED_DEC_10}
    >
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <P>
        Shipbadge reads what a site already serves to the public and reports what it finds. This
        page lists every check, how the two scores are computed and what the scanner will never do.
        The numbers below are read from the scanner&apos;s own code, so they are the ones in use.
      </P>
      <Toc
        items={[
          { href: '#score', label: 'Security score' },
          { href: '#ai-score', label: 'AI-ready score' },
          { href: '#badge', label: 'Badge rules' },
          { href: '#checks', label: 'Every check' },
          { href: '#safety', label: 'Safety model and what is out of scope' },
        ]}
      />

      <section id="score" aria-label="Security score (0 to 100)">
        <H2>Security score (0 to 100)</H2>
        <P>
          The score starts at 100 and loses a fixed penalty for each finding. Higher is safer. How
          many findings a check can raise depends on the check: leaked secrets give one finding per
          distinct value per location, deep scans give one finding per exposed source map, and every
          other check gives at most one finding per kind (for example one for all session cookies,
          one for all mixed-content scripts), so a site with many similar problems is not punished
          once per item.
        </P>
        <FactList
          label="Penalty per finding by severity"
          rows={SEVERITIES.map((s) => ({
            label: `${s} finding`,
            value: `-${SEVERITY_PENALTY[s]}`,
          }))}
        />
        <P gapTop>
          Some notes say &quot;this is fine&quot; or are advice only and cost nothing:{' '}
          {[...NO_PENALTY_RULES].map((r, i) => (
            <span key={r}>
              {i > 0 ? ', ' : ''}
              <Code>{r}</Code>
            </span>
          ))}
          .
        </P>
        <P gapTop>
          A certificate that browsers reject also caps the score, because visitors see a full-page
          warning. When several apply, the lowest cap wins:
        </P>
        <FactList
          label="Score caps for certificate trust failures"
          rows={Object.entries(TRUST_SCORE_CAPS).map(([rule, cap]) => ({
            label: TRUST_NAMES[rule] ?? rule,
            value: `max ${cap}`,
          }))}
        />
        <P gapTop>
          The letter grade is a view of the score:{' '}
          {gradeBands()
            .map((b) => `${b.grade} from ${b.from} (${gradeLabel(b.grade)})`)
            .join(', ')}
          .
        </P>
      </section>

      <section id="ai-score" aria-label="AI-ready score (0 to 100)">
        <H2>AI-ready score (0 to 100)</H2>
        <P>
          The AI-ready score (&quot;agent exposure&quot;) shows what AI agents and crawlers can see
          on the site. It is a separate score and is computed only from the seven checks below. The
          security checks never change it, and it never changes the security score. A pass earns the
          full weight, a warning half and a failure none. Checks that do not apply to the site (no
          API schema, no agent endpoints) are left out and the remaining weights are scaled up to
          100. The weights add up to {aiTotal}.
        </P>
        <FactList
          label="AI-ready check weights"
          rows={Object.entries(AI_WEIGHTS).map(([id, w]) => ({
            label: AI_LABELS[id as keyof typeof AI_LABELS],
            value: `${w} points`,
          }))}
        />
        <P gapTop>
          A quick scan sends at most {AI_QUICK_MAX_PROBES} extra GET requests for these checks (
          <Code>{AI_PATHS.llms[0]}</Code>, the sitemap (from robots.txt, else{' '}
          <Code>{AI_PATHS.sitemapDefault}</Code>), <Code>{AI_PATHS.apiSchemaQuick[0]}</Code>,{' '}
          <Code>{AI_PATHS.agentQuick[0]}</Code>). Blocking AI crawlers in robots.txt is a valid
          choice and is never a failure.
        </P>
      </section>

      <section id="badge" aria-label="Badge rules">
        <H2>Badge rules</H2>
        <P>A site earns the free badge only when all of these hold:</P>
        <UL>
          <li>Both the security score and the AI-ready score are at least {BADGE_MIN_SCORE}.</li>
          <li>The report has no critical or high finding, whatever the scores say.</li>
          <li>
            The scan was of the home page over HTTPS (plain <Code>https://host/</Code>) and did not
            end on another host.
          </li>
          <li>Nothing was skipped because the site responded slowly.</li>
        </UL>
        <P gapTop>
          Badge tokens are signed, stateless and valid for {badgeDays} days. The newer cookie,
          mixed-content, subresource-integrity and DNS checks are never critical or high, so they
          lower the score but cannot block the badge by severity.
        </P>
      </section>

      <section id="checks" aria-label="Every check">
        <H2>Every check</H2>
        <P>
          Each check shows the severity it reports, what it looks for and why it matters. Quick
          scans read the home page, a short list of files and one TLS handshake. Checks marked
          &quot;deep only&quot; run in deep scans.
        </P>
        {CHECK_GROUPS.map((g) => (
          <div key={g.id}>
            <h3 id={`group-${g.id}`} style={{ margin: '28px 0 6px', fontSize: 18 }}>
              {g.title}
            </h3>
            <P>{g.intro}</P>
            <CheckList
              checks={g.checks.map((c) => ({
                id: c.id,
                name: c.name,
                looksFor: c.looksFor,
                severity: String(c.severity),
                why: c.why,
                badges: [
                  c.source === 'dns' ? 'DNS lookup' : c.source === 'page' ? 'no extra request' : '',
                  c.deepOnly ? 'deep only' : '',
                ].filter(Boolean),
              }))}
            />
          </div>
        ))}
        <h3 id="group-ai" style={{ margin: '28px 0 6px', fontSize: 18 }}>
          AI-ready checks
        </h3>
        <P>
          The seven checks behind the AI-ready score are described in{' '}
          <A href="/llms-full.txt">llms-full.txt</A>. Three of them can also raise a security
          finding: a public <Code>llms.txt</Code> that links private paths or holds token-like text,
          an API schema that lists admin routes or unprotected writes, and an agent manifest that
          advertises tools and says nothing about authentication (medium; a live key in{' '}
          <Code>llms.txt</Code> keeps its own critical or high severity). A manifest that states
          plainly that it is public by design (authentication type <Code>none</Code> or{' '}
          <Code>anonymous</Code>, <Code>required: false</Code>, <Code>security: []</Code>) passes
          with a note, the same way <Code>security: []</Code> does in an API schema. The rule is the
          same for every site.
        </P>
      </section>

      <section id="safety" aria-label="Safety model">
        <H2>Safety model</H2>
        <UL>
          <li>
            Passive and read-only: GET requests only. No exploits, no logins, no form submissions.
          </li>
          <li>
            robots.txt is read first. If it disallows ShipbadgeBot for the page, the scan stops. See{' '}
            <L to="/bot">ShipbadgeBot</L>.
          </li>
          <li>
            Every request to the site goes through one guarded fetcher: private, loopback and
            metadata addresses are refused, DNS answers are validated and pinned for the connection,
            redirects are re-checked, and response size and time are capped.
          </li>
          <li>
            The email/DNS checks only ask DNS about the site&apos;s domain. They send nothing to the
            site.
          </li>
          <li>
            The whole scan has a hard time limit; slow sites get fewer checks, never longer scans.
          </li>
        </UL>
        <P>
          The MCP server (<Code>/api/mcp</Code>), the command-line tool and the GitHub Action all
          call this same passive quick scan: the same checks, scores, guards and per-IP limit as the
          web scanner. They add no new probing.
        </P>
        <P>
          Limits: a few free scans a day per IP address, a daily cap on live scans of any one site
          (20 a day by default, so one site cannot be scanned over and over; the example sites are
          exempt) and a daily capacity for the whole service. A report of a site&apos;s home page is
          reused for 10 minutes without using a scan, or for an hour when the site is being scanned
          a lot. When a site has reached its daily cap you see its latest stored report, marked with
          the time it was made, or a message saying when to come back.
        </P>
        <H2>Deliberately out of scope</H2>
        <UL>
          <li>
            Active testing: injection, fuzzing, open-redirect or auth-bypass probing, brute force.
          </li>
          <li>
            Authenticated testing: anything behind a login, which would need your credentials.
          </li>
          <li>
            Crawling: Shipbadge reads the home page and a few linked files, not the whole site.
          </li>
          <li>Anything that needs a guarantee: a clean report is not proof of security.</li>
        </UL>
        <P gapTop>
          Found a check that is wrong or noisy? Tell us at <A href={CONTACT_URL}>{CONTACT_URL}</A>.
        </P>
      </section>
    </LegalPage>
  );
}
