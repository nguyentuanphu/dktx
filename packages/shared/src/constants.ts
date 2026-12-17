// Central public-safe configuration constants for HNMO VPS Remote (HVR).
// Override per deployment via environment variables rather than hardcoding endpoints elsewhere.

export const DEFAULT_HVR_HUB_ORIGIN = 'https://hnmo.au';
export const DEFAULT_HVR_UPDATE_FEED_URL = `${DEFAULT_HVR_HUB_ORIGIN}/api/hvr/latest`;
export const DEFAULT_HVR_LINUX_DOWNLOAD_URL = `${DEFAULT_HVR_HUB_ORIGIN}/download/hvr?asset=linux`;
