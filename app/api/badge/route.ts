import { NextRequest, NextResponse } from 'next/server';
import { describeScanBadge, renderBadgeSvg } from '@/lib/badge';
import { withCoverage } from '@/lib/coverage';
import { admitScan, admitSharedRemoteScan } from '@/lib/rate-limit';
import { UpstreamError } from '@/lib/remote';
import { SecurityScanner } from '@/lib/scanner';
import { fetchRemoteTarget, TargetError } from '@/lib/targets';

export const maxDuration = 60;

function svgResponse(svg: string, status: number, cacheControl: string) {
  return new NextResponse(svg, {
    status,
    headers: {
      'Content-Type': 'image/svg+xml; charset=utf-8',
      'Cache-Control': cacheControl,
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

export async function GET(request: NextRequest) {
  const target = request.nextUrl.searchParams.get('target')?.trim() || '';
  if (!target || target.length > 2048) {
    return svgResponse(
      renderBadgeSvg({ label: 'SkillScan', value: 'invalid target', tone: 'neutral' }),
      400,
      'no-store'
    );
  }

  let release: (() => void) | null = null;
  try {
    const key = request.headers.get('x-real-ip') || 'unknown';
    release = admitScan(key, true);
    if (!release || !(await admitSharedRemoteScan(request.signal))) {
      return svgResponse(
        renderBadgeSvg({ label: 'SkillScan', value: 'rate limited', tone: 'neutral' }),
        429,
        'no-store'
      );
    }

    const normalized = /^[a-z][a-z0-9+.-]*:/i.test(target) ? target : `https://${target}`;
    const bundle = await fetchRemoteTarget(normalized, request.signal, { publicGitHubOnly: true });
    if (!bundle.files.length) {
      return svgResponse(
        renderBadgeSvg({ label: 'SkillScan', value: 'no files', tone: 'neutral' }),
        400,
        'public, max-age=300, s-maxage=600'
      );
    }

    const result = withCoverage(await new SecurityScanner().scan(bundle.files), bundle);
    const descriptor = describeScanBadge(result);
    return svgResponse(
      renderBadgeSvg(descriptor),
      200,
      'public, max-age=300, s-maxage=3600, stale-while-revalidate=86400'
    );
  } catch (error) {
    if (error instanceof TargetError) {
      return svgResponse(
        renderBadgeSvg({ label: 'SkillScan', value: 'unsupported target', tone: 'neutral' }),
        400,
        'no-store'
      );
    }
    if (error instanceof UpstreamError) {
      return svgResponse(
        renderBadgeSvg({ label: 'SkillScan', value: 'upstream busy', tone: 'neutral' }),
        error.status,
        'no-store'
      );
    }
    return svgResponse(
      renderBadgeSvg({ label: 'SkillScan', value: 'unavailable', tone: 'neutral' }),
      500,
      'no-store'
    );
  } finally {
    release?.();
  }
}
