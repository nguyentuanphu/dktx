// Central public-safe configuration constants for HNMO VPS Remote (HVR).
// Override per deployment via environment variables rather than hardcoding endpoints elsewhere.

export const DEFAULT_HVR_HUB_ORIGIN = 'https://hnmo.au';
export const DEFAULT_HVR_UPDATE_FEED_URL = `${DEFAULT_HVR_HUB_ORIGIN}/api/hvr/latest`;
export const DEFAULT_HVR_LINUX_DOWNLOAD_URL = `${DEFAULT_HVR_HUB_ORIGIN}/download/hvr?asset=linux`;
export const DEFAULT_HVR_HUB_AUTH_PUBLIC_KEY_URL = `${DEFAULT_HVR_HUB_ORIGIN}/api/hvr-auth/public-key`;
export const DEFAULT_HVR_HUB_AUTH_START_URL = `${DEFAULT_HVR_HUB_ORIGIN}/api/hvr-auth/start`;
export const DEFAULT_HVR_HUB_AUTH_EXCHANGE_URL = `${DEFAULT_HVR_HUB_ORIGIN}/api/hvr-auth/exchange`;
export const HVR_HUB_AUTH_SIGN_DOMAIN = 'HNMO-HVR-IDENTITY-V1\n';
export const HVR_HUB_AUTH_PURPOSE = 'hvr-google-signin-v1';
