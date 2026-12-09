import { pageMetadata } from '@/lib/seo';
import { LANDING_META_DESCRIPTION } from '@/lib/ui/content';
import { faqJsonLd, webApplicationJsonLd } from '@/lib/ui/jsonld';
import { JsonLd } from '@/components/JsonLd';
import { HeroSection } from '@/components/landing/Hero';
import { QuantumSection } from '@/components/landing/Quantum';
import { StepsSection } from '@/components/landing/Steps';
import { SampleResultSection } from '@/components/landing/SampleResult';
import { AgentsSection } from '@/components/landing/Agents';
import { FaqSection } from '@/components/landing/Faq';
import { FinalCta } from '@/components/landing/FinalCta';

export const metadata = pageMetadata({ description: LANDING_META_DESCRIPTION, path: '/' });

export default function HomePage() {
  return (
    <>
      <JsonLd data={webApplicationJsonLd()} />
      <JsonLd data={faqJsonLd()} />
      <HeroSection />
      <QuantumSection />
      <StepsSection />
      <SampleResultSection />
      <AgentsSection />
      <FaqSection />
      <FinalCta />
    </>
  );
}
