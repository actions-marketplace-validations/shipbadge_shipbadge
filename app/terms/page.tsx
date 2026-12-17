import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import {
  CONTACT_EMAIL,
  CONTACT_MAILTO,
  CONTACT_URL,
  GOVERNING_LAW,
  LAST_UPDATED_DEC_13,
  OPERATOR_NAME,
} from '@/lib/site';
import { A, H2, L, LegalPage, P } from '@/components/legal/LegalKit';

const PAGE = {
  title: 'Terms of Service',
  description:
    'Terms for Shipbadge, the free website exposure scanner: authorization, what a scan is, no warranty, and limited liability.',
  path: '/terms',
};

export const metadata = pageMetadata(PAGE);

export default function TermsPage() {
  return (
    <LegalPage
      eyebrow="Shipbadge legal"
      title="Terms of Service"
      headingId="dl-terms-heading"
      updated={LAST_UPDATED_DEC_13}
    >
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <P gapTop>
        These terms cover Shipbadge, the website exposure scanner: free scans in the browser and
        through the free scan API. Shipbadge is run by {OPERATOR_NAME} (&quot;we&quot;).
      </P>

      <H2>Acceptance</H2>
      <P>
        By running a scan or calling the Shipbadge API you agree to these terms and to our{' '}
        <L to="/acceptable-use">Acceptable Use</L> policy. If you do not agree, do not use
        Shipbadge.
      </P>

      <H2>You must be authorized</H2>
      <P>
        Only scan sites you own or are authorized to test. You are responsible for every scan you or
        your agent requests. See <L to="/acceptable-use">Acceptable Use</L> for what is not allowed.
      </P>

      <H2>What a scan is</H2>
      <P>
        Scans are best-effort and passive: GET requests only, no exploits, no form submissions, no
        logins. A scan is not a penetration test and not a security guarantee. A clean report does
        not mean a site is secure, and a finding may be wrong.
      </P>

      <H2>Limits</H2>
      <P>
        Each visitor can run a limited number of scans per day, and the service as a whole has a
        daily capacity. We may change or enforce these limits, and block abusive use, at any time.
      </P>

      <H2>No warranty, limited liability</H2>
      <P>
        Shipbadge is provided free of charge, &quot;as is&quot; and &quot;as available&quot;,
        without warranties of any kind. To the maximum extent permitted by law, we are not liable
        for indirect or consequential damages, lost profits, or any loss arising from your use of
        Shipbadge or from relying on a scan result, and our liability for any claim is limited to
        the maximum extent permitted by law.
      </P>

      <H2>Availability and changes</H2>
      <P>
        We may modify, suspend, or discontinue Shipbadge or any part of it at any time. We may
        update these terms; the date at the top shows the latest version.
      </P>

      <H2>Governing law</H2>
      <P>
        These terms are governed by the laws of {GOVERNING_LAW}, without regard to its
        conflict-of-law rules.
      </P>

      <H2>Contact</H2>
      <P>
        For public questions, open an issue at <A href={CONTACT_URL}>{CONTACT_URL}</A>. For abuse
        reports, opt-out requests or anything private, email{' '}
        <A href={CONTACT_MAILTO}>{CONTACT_EMAIL}</A>.
      </P>
    </LegalPage>
  );
}
