import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import { CONTACT_URL } from '@/lib/site';
import { A, Code, H2, L, LegalPage, P, Pre, UL } from '@/components/legal/LegalKit';

const PAGE = {
  title: 'Acceptable Use',
  description:
    'Rules for using Deploylens: scan only sites you own or are authorized to test, how site owners can opt out, and how to report abuse.',
  path: '/acceptable-use',
};

export const metadata = pageMetadata(PAGE);

export default function AcceptableUsePage() {
  return (
    <LegalPage eyebrow="Deploylens legal" title="Acceptable Use" headingId="dl-aup-heading" updated>
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <P gapTop>
        Deploylens scans websites on request. These rules keep that safe for the people who run
        those sites. They apply to everyone who uses Deploylens, in the browser or through the free
        API.
      </P>

      <H2>Scan only what you are allowed to scan</H2>
      <P>
        Only scan sites you own or are authorized to test. If you are not sure you have permission,
        do not scan. You are responsible for every scan you or your agent requests.
      </P>

      <H2>What is not allowed</H2>
      <UL>
        <li>Using Deploylens to attack, break into, or gain unauthorized access to a site.</li>
        <li>Harassing a site owner or using scan results to threaten or extort anyone.</li>
        <li>
          Overloading a site, for example by scanning the same target again and again or running
          scans in bulk to cause load.
        </li>
        <li>Getting around rate limits or blocks.</li>
        <li>Using Deploylens for anything illegal where you are or where the target is.</li>
      </UL>

      <H2>What Deploylens does and does not do</H2>
      <P>
        Scans send GET requests only, with a user agent that identifies DeploylensBot. They read
        robots.txt first and stop if the site disallows the scan. They do not run exploits, submit
        forms, or log in. Details are on the <L to="/bot">DeploylensBot page</L>.
      </P>

      <H2>Blocking</H2>
      <P>
        We may block a target or a client at any time, without notice, if we think these rules are
        being broken or a site owner has asked us to stop.
      </P>

      <H2>Site owners: opting out</H2>
      <P>
        To stop DeploylensBot scanning your site, add this to your <Code>robots.txt</Code>:
      </P>
      <Pre>{'User-agent: DeploylensBot\nDisallow: /'}</Pre>
      <P gapTop>
        A <Code>User-agent: [removed]</Code> group is honoured too. You can also open an issue at{' '}
        <A href={CONTACT_URL}>{CONTACT_URL}</A> and we will add your site to our block list.
      </P>

      <H2>Report abuse</H2>
      <P>
        If you think Deploylens was used against your site or someone else&apos;s in a way that
        breaks these rules, open an issue at <A href={CONTACT_URL}>{CONTACT_URL}</A>. Include the
        site, the approximate time, and the DeploylensBot request lines from your logs if you have
        them. Please do not post secrets or private details in a public issue.
      </P>

      <P gapTop>
        See also our <L to="/terms">Terms</L>, <L to="/privacy">Privacy Policy</L> and{' '}
        <L to="/disclaimer">Disclaimer</L>.
      </P>
    </LegalPage>
  );
}
