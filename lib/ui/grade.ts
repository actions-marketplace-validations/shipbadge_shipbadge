import { SH } from '@/lib/ui/theme/tokens';

export type ExposureGrade = 'A' | 'B' | 'C' | 'D' | 'F';

/** Letter grade derived from backend exposure score (0–100, higher is safer). */
export function scoreToGrade(score: number): ExposureGrade {
  const s = Math.max(0, Math.min(100, Math.round(score)));
  if (s >= 90) return 'A';
  if (s >= 80) return 'B';
  if (s >= 70) return 'C';
  if (s >= 60) return 'D';
  return 'F';
}

export function gradeColor(grade: ExposureGrade): string {
  switch (grade) {
    case 'A':
      return SH.mint;
    case 'B':
      return SH.sky;
    case 'C':
      return SH.med;
    case 'D':
      return SH.high;
    default:
      return SH.crit;
  }
}

const GRADE_LABELS: Record<ExposureGrade, string> = {
  A: 'Looking good',
  B: 'Mostly fine',
  C: 'Some gaps',
  D: 'Needs work',
  F: 'At risk',
};

/** Short plain-language verdict shown next to the grade, e.g. "Needs work". */
export function gradeLabel(grade: ExposureGrade): string {
  return GRADE_LABELS[grade];
}
