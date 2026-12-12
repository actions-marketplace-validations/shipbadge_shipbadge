import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import { CONTACT_EMAIL, CONTACT_MAILTO, CONTACT_URL, LAST_UPDATED_DEC_12 } from '@/lib/site';
import { A, Code, H2, L, LegalPage, P, Pre, UL } from '@/components/legal/LegalKit';

const PAGE = {
  title: 'Acceptable Use',
  description:
    'Rules for using Shipbadge: scan only sites you own or are authorized to test, how site owners can opt out, how reports may be shared, and how to report abuse.',
  path: '/acceptable-use',
};

export const metadata = pageMetadata(PAGE);

export default function AcceptableUsePage() {
  return (
    <LegalPage
      eyebrow="Shipbadge legal"
      title="Acceptable Use"
      headingId="dl-aup-heading"
      updated={LAST_UPDATED_DEC_12}
    >
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <P gapTop>
        Shipbadge scans websites on request. These rules keep that safe for the people who run those
        sites. They apply to everyone who uses Shipbadge, in the browser or through the free API.
      </P>

      <H2>Scan only what you are allowed to scan</H2>
      <P>
        Only scan sites you own or are authorized to test. If you are not sure you have permission,
        do not scan. You are responsible for every scan you or your agent requests.
      </P>

      <H2>What is not allowed</H2>
      <UL>
        <li>Using Shipbadge to attack, break into, or gain unauthorized access to a site.</li>
        <li>Harassing a site owner or using scan results to threaten or extort anyone.</li>
        <li>
          Overloading a site, for example by scanning the same target again and again or running
          scans in bulk to cause load.
        </li>
        <li>Getting around rate limits or blocks.</li>
        <li>
          Sharing a report link to harass, shame or expose someone, or to point attackers at a site
          you do not own.
        </li>
        <li>Using Shipbadge for anything illegal where you are or where the target is.</li>
      </UL>

      <H2>What Shipbadge does and does not do</H2>
      <P>
        Scans send GET requests only, with a user agent that identifies ShipbadgeBot. They read
        robots.txt first and stop if the site disallows the scan. They do not run exploits, submit
        forms, or log in. Details are on the <L to="/bot">ShipbadgeBot page</L>.
      </P>

      <H2>Sharing reports</H2>
      <P>
        A result has a Create share link button. A link makes that report public to anyone who has
        it for 30 days. Share a report only for a site you own or are allowed to test, or with the
        site owner&apos;s agreement. Shared reports hide the location and a preview of any secret,
        but they still describe weaknesses, so do not post a link to a site that is not yours. The
        person who creates a link cannot revoke it. If a shared report about your site should not be
        public, or a link is being misused, open an issue at <A href={CONTACT_URL}>{CONTACT_URL}</A>{' '}
        with the link and we will take it down and, if you ask, add your site to our block list.
      </P>

      <H2>Blocking</H2>
      <P>
        We may block a target or a client at any time, without notice, if we think these rules are
        being broken or a site owner has asked us to stop.
      </P>

      <H2>Site owners: opting out</H2>
      <P>
        To stop ShipbadgeBot scanning your site, add this to your <Code>robots.txt</Code>:
      </P>
      <Pre>{'User-agent: ShipbadgeBot\nDisallow: /'}</Pre>
      <P gapTop>
        You can also open an issue at <A href={CONTACT_URL}>{CONTACT_URL}</A> and we will add your
        site to our block list.
      </P>

      <H2>Report abuse</H2>
      <P>
        If you think Shipbadge was used against your site or someone else&apos;s in a way that
        breaks these rules, open an issue at <A href={CONTACT_URL}>{CONTACT_URL}</A>. Include the
        site, the approximate time, and the ShipbadgeBot request lines from your logs if you have
        them. Please do not post secrets or private details in a public issue; email{' '}
        <A href={CONTACT_MAILTO}>{CONTACT_EMAIL}</A> for those.
      </P>

      <P gapTop>
        See also our <L to="/terms">Terms</L>, <L to="/privacy">Privacy Policy</L> and{' '}
        <L to="/disclaimer">Disclaimer</L>.
      </P>
    </LegalPage>
  );
}
