import { SITE_URL } from './site';
import type { ScanResult } from './types';

export type BadgeTone = 'pass' | 'review' | 'block' | 'neutral';

export interface BadgeDescriptor {
  label: string;
  value: string;
  tone: BadgeTone;
}

const TONE_COLOR: Record<BadgeTone, string> = {
  pass: '#16a34a',
  review: '#d97706',
  block: '#dc2626',
  neutral: '#52525b',
};

export function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function describeScanBadge(result: Pick<ScanResult, 'riskLevel' | 'grade' | 'score' | 'findings' | 'partial'>): BadgeDescriptor {
  const count = result.findings.length;
  const partialSuffix = result.partial ? ' · partial' : '';

  if (result.riskLevel === 'pass') {
    return {
      label: 'SkillScan',
      value: `pass · ${result.grade} (${result.score})${partialSuffix}`,
      tone: 'pass',
    };
  }

  if (result.riskLevel === 'review') {
    const noun = count === 1 ? 'finding' : 'findings';
    return {
      label: 'SkillScan',
      value: `review · ${count} ${noun}${partialSuffix}`,
      tone: 'review',
    };
  }

  const noun = count === 1 ? 'finding' : 'findings';
  return {
    label: 'SkillScan',
    value: `block · ${count} ${noun}${partialSuffix}`,
    tone: 'block',
  };
}

function estimateTextWidth(text: string): number {
  return Math.max(44, Math.round(text.length * 6.5) + 16);
}

export function renderBadgeSvg({ label, value, tone }: BadgeDescriptor): string {
  const safeLabel = escapeXml(label);
  const safeValue = escapeXml(value);
  const leftWidth = estimateTextWidth(label);
  const rightWidth = estimateTextWidth(value);
  const totalWidth = leftWidth + rightWidth;
  const color = TONE_COLOR[tone];

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${safeLabel}: ${safeValue}">`,
    `  <title>${safeLabel}: ${safeValue}</title>`,
    `  <clipPath id="r"><rect width="${totalWidth}" height="20" rx="3" fill="#fff"/></clipPath>`,
    `  <g clip-path="url(#r)">`,
    `    <rect width="${leftWidth}" height="20" fill="#18181b"/>`,
    `    <rect x="${leftWidth}" width="${rightWidth}" height="20" fill="${color}"/>`,
    `  </g>`,
    `  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">`,
    `    <text x="${Math.round(leftWidth / 2)}" y="14">${safeLabel}</text>`,
    `    <text x="${leftWidth + Math.round(rightWidth / 2)}" y="14">${safeValue}</text>`,
    `  </g>`,
    `</svg>`,
  ].join('\n');
}

export function buildBadgeUrl(targetUrl: string): string {
  const encoded = encodeURIComponent(targetUrl.trim());
  return `${SITE_URL}/api/badge?target=${encoded}`;
}

export function buildBadgeMarkdown(targetUrl: string): string {
  const encoded = encodeURIComponent(targetUrl.trim());
  const badgeUrl = `${SITE_URL}/api/badge?target=${encoded}`;
  const linkUrl = `${SITE_URL}/?target=${encoded}`;
  return `[![SkillScan](${badgeUrl})](${linkUrl})`;
}
