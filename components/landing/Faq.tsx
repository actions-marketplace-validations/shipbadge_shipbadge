'use client';

import React from 'react';
import { Box } from '@mui/material';
import { FaqItem } from '@/components/FaqItem';
import { SH } from '@/lib/ui/theme/tokens';
import { Section, SectionHead } from '@/components/landing/common';
import { CODE_AUDIT_FAQ, FAQ_ITEMS, P256_FAQ, SOURCE_LINKS } from '@/lib/ui/content';

const FaqSources: React.FC<{ keys: readonly (keyof typeof SOURCE_LINKS)[] }> = ({ keys }) => (
  <Box component="span" sx={{ display: 'block', mt: '8px', fontSize: '13px', color: SH.faint }}>
    Sources:{' '}
    {keys.map((key, i) => {
      const s = SOURCE_LINKS[key];
      return (
        <React.Fragment key={s.href}>
          {i > 0 && ', '}
          <Box
            component="a"
            href={s.href}
            target="_blank"
            rel="noopener noreferrer"
            sx={{ color: 'inherit', textDecoration: 'underline', textUnderlineOffset: '2px' }}
          >
            {s.label}
          </Box>
        </React.Fragment>
      );
    })}
    .
  </Box>
);

const answerWithSources = (
  answer: string,
  keys: readonly (keyof typeof SOURCE_LINKS)[],
): React.ReactNode => (
  <>
    {answer}
    <FaqSources keys={keys} />
  </>
);

export const FaqSection: React.FC = () => (
  <Section id="faq" sx={{ pt: '20px' }}>
    <SectionHead id="faq" eyebrow="FAQ" title="Quick answers." />
    <Box sx={{ maxWidth: 780 }}>
      {FAQ_ITEMS.map((f) => (
        <FaqItem
          key={f.question}
          question={f.question}
          answer={
            f.question === P256_FAQ.question
              ? answerWithSources(f.answer, P256_FAQ.sources)
              : f.question === CODE_AUDIT_FAQ.question
                ? answerWithSources(f.answer, CODE_AUDIT_FAQ.sources)
                : f.answer
          }
        />
      ))}
    </Box>
  </Section>
);
