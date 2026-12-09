import { jsonLdString } from '@/lib/ui/jsonld';

/** Inline JSON-LD block (a data block, not executable, so CSP script-src does not apply). */
export function JsonLd({ data }: { data: unknown }) {
  return (
    <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: jsonLdString(data) }} />
  );
}
