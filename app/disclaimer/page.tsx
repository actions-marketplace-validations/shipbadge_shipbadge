import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import { CONTACT_URL } from '@/lib/site';
import { A, H2, L, LegalPage, P } from '@/components/legal/LegalKit';

const PAGE = {
  title: 'Disclaimer',
  description:
    'Deploylens scan results are informational only: they can contain false positives and false negatives and are not security advice or a guarantee.',
  path: '/disclaimer',
};

export const metadata = pageMetadata(PAGE);

export default function DisclaimerPage() {
  return (
    <LegalPage
      eyebrow="Deploylens legal"
      title="Disclaimer"
      headingId="dl-disclaimer-heading"
      updated
    >
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <P gapTop>
        Deploylens scan results are informational only. Scans can produce false positives (reporting
        a problem that is not real) and false negatives (missing a real problem).
      </P>

      <H2>Not security advice</H2>
      <P>
        A scan is not professional security advice, a penetration test, or a guarantee that a site
        is secure. It only looks at what is publicly visible from outside, passively. Have a
        qualified professional review anything important.
      </P>

      <H2>Third-party sites</H2>
      <P>
        Deploylens reports what it observes on the site you ask it to scan. We do not verify who
        owns a site and we are not responsible for how scan results are used. See{' '}
        <L to="/acceptable-use">Acceptable Use</L> and <L to="/terms">Terms</L>.
      </P>

      <H2>Questions</H2>
      <P>
        Open an issue at <A href={CONTACT_URL}>{CONTACT_URL}</A>.
      </P>
    </LegalPage>
  );
}
