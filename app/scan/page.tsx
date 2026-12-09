import { pageMetadata } from '@/lib/seo';
import { SCAN_META_DESCRIPTION } from '@/lib/ui/content';
import ScanClient from '@/components/ScanClient';

export const metadata = pageMetadata({
  title: 'Free exposure scan',
  description: SCAN_META_DESCRIPTION,
  path: '/scan',
});

export default function ScanPage() {
  return <ScanClient />;
}
