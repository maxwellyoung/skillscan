import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildBadgeMarkdown,
  buildBadgeUrl,
  describeScanBadge,
  escapeXml,
  renderBadgeSvg,
} from '../lib/badge';

test('describeScanBadge formats pass, review, block, and partial states truthfully', () => {
  assert.deepEqual(
    describeScanBadge({ riskLevel: 'pass', grade: 'A', score: 98, findings: [], partial: false }),
    { label: 'SkillScan', value: 'pass · A (98)', tone: 'pass' }
  );

  assert.deepEqual(
    describeScanBadge({
      riskLevel: 'review',
      grade: 'C',
      score: 72,
      findings: [{} as never, {} as never],
      partial: true,
    }),
    { label: 'SkillScan', value: 'review · 2 findings · partial', tone: 'review' }
  );

  assert.deepEqual(
    describeScanBadge({
      riskLevel: 'block',
      grade: 'F',
      score: 12,
      findings: [{} as never],
      partial: false,
    }),
    { label: 'SkillScan', value: 'block · 1 finding', tone: 'block' }
  );
});

test('renderBadgeSvg escapes XML special characters and renders valid SVG', () => {
  const svg = renderBadgeSvg({
    label: 'Skill<Scan>',
    value: 'clean & "verified"',
    tone: 'pass',
  });
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.match(svg, /Skill&lt;Scan&gt;/);
  assert.match(svg, /clean &amp; &quot;verified&quot;/);
  assert.doesNotMatch(svg, /<Scan>/);
  assert.equal(escapeXml("a'b"), 'a&#39;b');
});

test('buildBadgeUrl and buildBadgeMarkdown encode target URLs cleanly', () => {
  const target = 'https://github.com/maxwellyoung/skillscan';
  const url = buildBadgeUrl(target);
  const md = buildBadgeMarkdown(target);
  assert.equal(
    url,
    'https://skillscan.ninetynine.digital/api/badge?target=https%3A%2F%2Fgithub.com%2Fmaxwellyoung%2Fskillscan'
  );
  assert.equal(
    md,
    '[![SkillScan](https://skillscan.ninetynine.digital/api/badge?target=https%3A%2F%2Fgithub.com%2Fmaxwellyoung%2Fskillscan)](https://skillscan.ninetynine.digital/?target=https%3A%2F%2Fgithub.com%2Fmaxwellyoung%2Fskillscan)'
  );
});
