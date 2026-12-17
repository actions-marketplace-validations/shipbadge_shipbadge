import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import { CONTACT_EMAIL, CONTACT_MAILTO, CONTACT_URL, LAST_UPDATED_DEC_12 } from '@/lib/site';
import { A, H2, L, LegalPage, P } from '@/components/legal/LegalKit';

const PAGE = {
  title: 'Privacy Policy',
  description:
    'What Shipbadge stores when you run a scan: a keyed hash of your IP address with the scanned hostname for 14 days, cached reports with redacted secrets, and a public report only if you create a share link. No accounts, no payment data.',
  path: '/privacy',
};

export const metadata = pageMetadata(PAGE);

export default function PrivacyPage() {
  return (
    <LegalPage
      eyebrow="Shipbadge legal"
      title="Privacy Policy"
      headingId="dl-privacy-heading"
      updated={LAST_UPDATED_DEC_12}
    >
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <P gapTop>
        This page explains what Shipbadge, the website scanner, stores when you use it. There are no
        accounts and nothing to sign up for.
      </P>

      <H2>Scan logs</H2>
      <P>
        For each scan request we keep a record that pairs a pseudonymous keyed hash of your IP
        address with the hostname that was scanned (no path and no query string), together with the
        scan mode, the result code and how long the scan took. The hash is an HMAC made with a
        secret key; your IP address itself is never stored or logged by the scanner. These records
        are kept for 14 days and then deleted.
      </P>

      <H2>Rate-limit counters</H2>
      <P>
        To enforce the free-scan limit we keep request counters per client (the same keyed hash) and
        per network (an IPv4 /24 or an IPv6 /48, also hashed). They are kept for the current and the
        previous UTC day.
      </P>

      <H2>Team tier interest question</H2>
      <P>
        The home page asks whether your team would use a team tier (&quot;Yes, I&apos;d use it&quot;
        or &quot;Not for us&quot;). Your answer adds one to a daily total, and the total is all the
        counter stores: a date and two numbers, with no email address, IP address, user agent or
        referrer. To count one answer per visitor per day, the answer sets a flag on your existing
        pseudonymous rate-limit record (the keyed hash of your network address that rate limiting
        already holds), and adds one to a small counter on your network&apos;s record, which limits
        answers per network. Those records are deleted with the rate-limit counters after the
        previous UTC day. Your browser also remembers your answer in its local storage so the page
        can show its thanks message.
      </P>

      <H2>Cached reports</H2>
      <P>
        A finished report of a site&apos;s home page is normally cached for up to 10 minutes. During
        that time anyone who scans the same site&apos;s home page is shown that report again instead
        of triggering a new scan. There are three exceptions. The example sites offered on the scan
        page are scanned once a day, and their reports are shown for up to 26 hours. A site that at
        least 3 different networks scanned in the last hour keeps its report for up to 60 minutes.
        When a site has reached its daily scan limit, its latest stored report, up to 2 days old, is
        shown instead of a new scan. Cached reports are stored for up to 2 days and then purged.
        Reports contain only redacted previews of any secrets found, never the full values. We never
        store plaintext secrets found on a scanned site.
      </P>

      <H2>Shared report links</H2>
      <P>
        Shared report links are created only when you click Create share link; they&apos;re public
        to anyone with the link and expire after 30 days. Until you click, nothing is made public. A
        shared report is the report you saw, with any secret finding shown without its location or
        preview, no query strings in URLs, and no internal scan id. It is stored under a random link
        id. After 30 days the link stops working at once and the stored copy is deleted in the next
        daily cleanup. You cannot revoke a link yourself; if a report about your site or app should
        not be public, ask for it to be taken down through the contact link below. A keyed hash of
        your IP address, and of your network, is counted per day only to limit how many links can be
        created.
      </P>

      <H2>Application and hosting logs</H2>
      <P>
        The application writes one log line per scan request with the hostname, the result code and
        timings. It does not include your IP address, the URL path or the query string. Our hosting
        provider, AWS, also operates the network and CDN in front of the site and may keep its own
        standard access logs (for example IP address, requested path, user agent and time) under its
        own retention.
      </P>

      <H2>Aggregate statistics</H2>
      <P>
        We may publish aggregate, anonymous statistics about how Shipbadge is used, such as the
        number of scans or common finding types. They are never tied to a person or to your address.
      </P>

      <H2>Your browser</H2>
      <P>
        The Shipbadge application sets no cookies. When you start a scan from the home page, the
        address you typed is kept briefly in your browser&apos;s session storage to pass it to the
        scan page, and is removed as soon as it has been read. We do not use Google Analytics or any
        other third-party analytics or tracking scripts.
      </P>

      <H2>No accounts or payments</H2>
      <P>Shipbadge needs no signup, and we collect no payment data. It is free to use.</P>

      <H2>Contact</H2>
      <P>
        For privacy questions, open an issue at <A href={CONTACT_URL}>{CONTACT_URL}</A>. For
        requests that involve private details, email <A href={CONTACT_MAILTO}>{CONTACT_EMAIL}</A>{' '}
        instead of opening a public issue. See also our <L to="/terms">Terms</L> and{' '}
        <L to="/acceptable-use">Acceptable Use</L> policy.
      </P>
    </LegalPage>
  );
}
