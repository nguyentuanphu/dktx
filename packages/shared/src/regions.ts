import { OCI_SDK_REGIONS, type OciSdkRegionEntry } from './ociRegions.generated.js';

export type OciRegionLanguage = 'vi' | 'en';

export interface OciApiRegionEntry {
  key?: string;
  name: string;
}

export interface OciRegionSubscriptionDto {
  regionKey?: string;
  regionName: string;
  status: string;
  isHomeRegion: boolean;
}

export interface OciRegionDisplayEntry {
  id: string;
  code: string;
  realm: string;
  isAsiaPacific: boolean;
  labelVi: string;
  labelEn: string;
  groupVi: string;
  groupEn: string;
}

export interface GroupedOciRegions {
  asiaPacific: OciRegionDisplayEntry[];
  other: OciRegionDisplayEntry[];
}

export interface DiscoveredAccountRegionsResponse {
  homeRegion: string;
  subscribedRegions: OciRegionSubscriptionDto[];
  monitoredRegions: string[];
  defaultMonitoredApplied: boolean;
  source: 'oci_identity_api' | 'sdk_catalog';
  catalog: OciSdkRegionEntry[];
}

/**
 * Preferred display order for Asia-Pacific regions (owner hosts in Singapore & Sydney first,
 * followed by major AP hubs requested, then any remaining/future `ap-*` SDK/API regions).
 */
const AP_PRIORITY_ORDER: readonly string[] = [
  'ap-singapore-1',
  'ap-sydney-1',
  'ap-melbourne-1',
  'ap-tokyo-1',
  'ap-osaka-1',
  'ap-seoul-1',
  'ap-chuncheon-1',
  'ap-mumbai-1',
  'ap-hyderabad-1',
  'ap-singapore-2',
  'ap-delhi-1',
  'ap-batam-1',
  'ap-kulai-2',
];

const AP_PRIORITY_INDEX = new Map<string, number>(
  AP_PRIORITY_ORDER.map((id, idx) => [id, idx]),
);

const FRIENDLY_REGION_LABELS: Readonly<Record<string, { vi: string; en: string }>> = {
  // Commercial Asia-Pacific (oc1)
  'ap-singapore-1': { vi: 'Singapore', en: 'Singapore' },
  'ap-singapore-2': { vi: 'Singapore 2 (Tây)', en: 'Singapore West (2)' },
  'ap-sydney-1': { vi: 'Sydney (Úc)', en: 'Sydney (Australia)' },
  'ap-melbourne-1': { vi: 'Melbourne (Úc)', en: 'Melbourne (Australia)' },
  'ap-tokyo-1': { vi: 'Tokyo (Nhật)', en: 'Tokyo (Japan)' },
  'ap-osaka-1': { vi: 'Osaka (Nhật)', en: 'Osaka (Japan)' },
  'ap-seoul-1': { vi: 'Seoul (Hàn)', en: 'Seoul (South Korea)' },
  'ap-chuncheon-1': { vi: 'Chuncheon (Hàn)', en: 'Chuncheon (South Korea)' },
  'ap-mumbai-1': { vi: 'Mumbai (Ấn Độ)', en: 'Mumbai (India)' },
  'ap-hyderabad-1': { vi: 'Hyderabad (Ấn Độ)', en: 'Hyderabad (India)' },
  'ap-delhi-1': { vi: 'Delhi NCR (Ấn Độ)', en: 'Delhi NCR (India)' },
  'ap-batam-1': { vi: 'Batam (Indonesia)', en: 'Batam (Indonesia)' },
  'ap-kulai-2': { vi: 'Kulai / Johor (Malaysia)', en: 'Kulai / Johor (Malaysia)' },
  // Common commercial North America / Europe / Middle East / South America / Africa
  'us-ashburn-1': { vi: 'Ashburn (Đông Mỹ)', en: 'US East (Ashburn)' },
  'us-ashburn-2': { vi: 'Ashburn 2 (Đông Mỹ)', en: 'US East (Ashburn 2)' },
  'us-phoenix-1': { vi: 'Phoenix (Tây Mỹ)', en: 'US West (Phoenix)' },
  'us-sanjose-1': { vi: 'San Jose (Tây Mỹ)', en: 'US West (San Jose)' },
  'us-chicago-1': { vi: 'Chicago (Trung Mỹ)', en: 'US Midwest (Chicago)' },
  'us-saltlake-2': { vi: 'Salt Lake (Mỹ)', en: 'US West (Salt Lake)' },
  'ca-toronto-1': { vi: 'Toronto (Canada)', en: 'Toronto (Canada)' },
  'ca-montreal-1': { vi: 'Montreal (Canada)', en: 'Montreal (Canada)' },
  'eu-frankfurt-1': { vi: 'Frankfurt (Đức)', en: 'Frankfurt (Germany)' },
  'eu-amsterdam-1': { vi: 'Amsterdam (Hà Lan)', en: 'Amsterdam (Netherlands)' },
  'eu-paris-1': { vi: 'Paris (Pháp)', en: 'Paris (France)' },
  'eu-zurich-1': { vi: 'Zurich (Thụy Sĩ)', en: 'Zurich (Switzerland)' },
  'eu-milan-1': { vi: 'Milan (Ý)', en: 'Milan (Italy)' },
  'eu-turin-1': { vi: 'Turin (Ý)', en: 'Turin (Italy)' },
  'eu-stockholm-1': { vi: 'Stockholm (Thụy Điển)', en: 'Stockholm (Sweden)' },
  'eu-marseille-1': { vi: 'Marseille (Pháp)', en: 'Marseille (France)' },
  'eu-madrid-1': { vi: 'Madrid (Tây Ban Nha)', en: 'Madrid (Spain)' },
  'eu-madrid-3': { vi: 'Madrid 3 (Tây Ban Nha)', en: 'Madrid 3 (Spain)' },
  'uk-london-1': { vi: 'London (Anh)', en: 'London (UK)' },
  'uk-cardiff-1': { vi: 'Newport / Cardiff (Anh)', en: 'Newport / Cardiff (UK)' },
  'me-dubai-1': { vi: 'Dubai (UAE)', en: 'Dubai (UAE)' },
  'me-abudhabi-1': { vi: 'Abu Dhabi (UAE)', en: 'Abu Dhabi (UAE)' },
  'me-jeddah-1': { vi: 'Jeddah (Ả Rập Xê Út)', en: 'Jeddah (Saudi Arabia)' },
  'me-riyadh-1': { vi: 'Riyadh (Ả Rập Xê Út)', en: 'Riyadh (Saudi Arabia)' },
  'il-jerusalem-1': { vi: 'Jerusalem (Israel)', en: 'Jerusalem (Israel)' },
  'sa-saopaulo-1': { vi: 'Sao Paulo (Brazil)', en: 'Sao Paulo (Brazil)' },
  'sa-vinhedo-1': { vi: 'Vinhedo (Brazil)', en: 'Vinhedo (Brazil)' },
  'sa-santiago-1': { vi: 'Santiago (Chile)', en: 'Santiago (Chile)' },
  'sa-valparaiso-1': { vi: 'Valparaiso (Chile)', en: 'Valparaiso (Chile)' },
  'sa-bogota-1': { vi: 'Bogota (Colombia)', en: 'Bogota (Colombia)' },
  'mx-queretaro-1': { vi: 'Queretaro (Mexico)', en: 'Queretaro (Mexico)' },
  'mx-monterrey-1': { vi: 'Monterrey (Mexico)', en: 'Monterrey (Mexico)' },
  'af-johannesburg-1': { vi: 'Johannesburg (Nam Phi)', en: 'Johannesburg (South Africa)' },
  'af-casablanca-1': { vi: 'Casablanca (Morocco)', en: 'Casablanca (Morocco)' },
};

function titleCaseRegionFallback(regionId: string): string {
  const parts = regionId.toLowerCase().split('-').filter(Boolean);
  if (parts.length >= 2) {
    const cityParts = parts.slice(1).map((seg) =>
      /^\d+$/.test(seg) ? seg : seg.charAt(0).toUpperCase() + seg.slice(1),
    );
    return `${cityParts.join(' ')} (${regionId})`;
  }
  return regionId;
}

export function isAsiaPacificRegionId(regionId: string): boolean {
  return regionId.trim().toLowerCase().startsWith('ap-');
}

/**
 * Merges the official `oci-common` SDK catalog with any regions discovered live from
 * OCI Identity `/20160918/regions` or `/regionSubscriptions` (filtering default commercial `oc1`
 * regions unless a live API response explicitly includes another realm's region).
 */
export function mergeOciRegionCatalog(
  liveApiRegions?: readonly OciApiRegionEntry[],
  includeNonCommercialSdkRealms = false,
): OciSdkRegionEntry[] {
  const byId = new Map<string, OciSdkRegionEntry>();

  for (const entry of OCI_SDK_REGIONS) {
    if (includeNonCommercialSdkRealms || entry.realm === 'oc1') {
      byId.set(entry.id, entry);
    }
  }

  if (Array.isArray(liveApiRegions)) {
    for (const apiItem of liveApiRegions) {
      const id = String(apiItem?.name ?? '').trim().toLowerCase();
      if (!id || !/^[a-z0-9-]+$/.test(id)) continue;
      const sdkKnown = OCI_SDK_REGIONS.find((r) => r.id === id);
      const code =
        String(apiItem?.key ?? sdkKnown?.code ?? '')
          .trim()
          .toUpperCase();
      byId.set(id, {
        id,
        code,
        realm: sdkKnown?.realm ?? 'oc1',
      });
    }
  }

  return sortOciRegionEntries(Array.from(byId.values()));
}

export function sortOciRegionEntries(
  entries: readonly OciSdkRegionEntry[],
): OciSdkRegionEntry[] {
  return [...entries].sort((a, b) => {
    const aAp = isAsiaPacificRegionId(a.id);
    const bAp = isAsiaPacificRegionId(b.id);
    if (aAp !== bAp) return aAp ? -1 : 1;

    if (aAp && bAp) {
      const aRank = AP_PRIORITY_INDEX.get(a.id) ?? Number.MAX_SAFE_INTEGER;
      const bRank = AP_PRIORITY_INDEX.get(b.id) ?? Number.MAX_SAFE_INTEGER;
      if (aRank !== bRank) return aRank - bRank;
    }

    return a.id.localeCompare(b.id);
  });
}

export function formatOciRegionDisplay(
  entry: Pick<OciSdkRegionEntry, 'id' | 'code' | 'realm'>,
): OciRegionDisplayEntry {
  const id = entry.id.trim().toLowerCase();
  const known = FRIENDLY_REGION_LABELS[id];
  const fallback = titleCaseRegionFallback(id);
  const ap = isAsiaPacificRegionId(id);

  return {
    id,
    code: entry.code,
    realm: entry.realm,
    isAsiaPacific: ap,
    labelVi: known ? `${known.vi} (${id})` : fallback,
    labelEn: known ? `${known.en} (${id})` : fallback,
    groupVi: ap ? 'Châu Á - Thái Bình Dương' : 'Khu vực khác',
    groupEn: ap ? 'Asia-Pacific' : 'Other regions',
  };
}

/**
 * Returns a concise friendly region name for machine cards & badges (without repeating raw ID
 * when already unambiguous in Simple Mode, or with ID when hovered/detailed).
 */
export function getOciRegionShortLabel(
  regionId: string | null | undefined,
  lang: OciRegionLanguage = 'vi',
): string {
  const clean = String(regionId ?? '').trim().toLowerCase();
  if (!clean) return lang === 'vi' ? 'Chưa rõ khu vực' : 'Unknown region';
  const known = FRIENDLY_REGION_LABELS[clean];
  if (known) {
    return lang === 'vi' ? known.vi : known.en;
  }
  return titleCaseRegionFallback(clean);
}

export function groupOciRegionsForSelect(
  liveApiRegions?: readonly OciApiRegionEntry[],
): GroupedOciRegions {
  const merged = mergeOciRegionCatalog(liveApiRegions);
  const asiaPacific: OciRegionDisplayEntry[] = [];
  const other: OciRegionDisplayEntry[] = [];

  for (const entry of merged) {
    const formatted = formatOciRegionDisplay(entry);
    if (formatted.isAsiaPacific) {
      asiaPacific.push(formatted);
    } else {
      other.push(formatted);
    }
  }

  return { asiaPacific, other };
}

export function isOutsideHomeRegion(
  targetRegion: string | null | undefined,
  homeRegion: string | null | undefined,
): boolean {
  const t = String(targetRegion ?? '').trim().toLowerCase();
  const h = String(homeRegion ?? '').trim().toLowerCase();
  return Boolean(t && h && t !== h);
}
