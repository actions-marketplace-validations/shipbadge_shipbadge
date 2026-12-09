import { JsonLd } from '@/components/JsonLd';
import { webPageJsonLd } from '@/lib/ui/jsonld';
import { pageMetadata } from '@/lib/seo';
import { SCAN_META_DESCRIPTION } from '@/lib/ui/content';
import ScanClient from '@/components/ScanClient';

const PAGE = {
  title: 'Free exposure scan',
  description: SCAN_META_DESCRIPTION,
  path: '/scan',
};

export const metadata = pageMetadata(PAGE);

export default function ScanPage() {
  return (
    <>
      <JsonLd
        data={webPageJsonLd({ path: PAGE.path, name: PAGE.title, description: PAGE.description })}
      />
      <ScanClient />
    </>
  );
}
