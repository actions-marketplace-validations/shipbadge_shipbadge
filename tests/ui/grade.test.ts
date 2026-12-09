import { describe, expect, it } from 'vitest';
import { gradeColor, gradeLabel, scoreToGrade } from '@/lib/ui/grade';
import { SH } from '@/lib/ui/theme/tokens';

describe('scoreToGrade', () => {
  it('maps score bands to letter grades', () => {
    expect(scoreToGrade(95)).toBe('A');
    expect(scoreToGrade(85)).toBe('B');
    expect(scoreToGrade(75)).toBe('C');
    expect(scoreToGrade(65)).toBe('D');
    expect(scoreToGrade(40)).toBe('F');
  });

  it('uses inclusive lower bounds and rounds', () => {
    expect(scoreToGrade(90)).toBe('A');
    expect(scoreToGrade(89.4)).toBe('B');
    expect(scoreToGrade(59.5)).toBe('D');
  });

  it('clamps out-of-range values', () => {
    expect(scoreToGrade(-5)).toBe('F');
    expect(scoreToGrade(150)).toBe('A');
  });
});

describe('gradeColor', () => {
  it('maps each grade to a design token color', () => {
    expect(gradeColor('A')).toBe(SH.mint);
    expect(gradeColor('B')).toBe(SH.sky);
    expect(gradeColor('C')).toBe(SH.med);
    expect(gradeColor('D')).toBe(SH.high);
    expect(gradeColor('F')).toBe(SH.crit);
  });
});

describe('gradeLabel', () => {
  it('gives every grade a plain-language verdict', () => {
    expect(gradeLabel('A')).toBe('Looking good');
    expect(gradeLabel('B')).toBe('Mostly fine');
    expect(gradeLabel('C')).toBe('Some gaps');
    expect(gradeLabel('D')).toBe('Needs work');
    expect(gradeLabel('F')).toBe('At risk');
  });
});
