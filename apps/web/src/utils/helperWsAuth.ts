function randomNonceHex(byteLength = 12): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Builds an authenticated loopback WebSocket URL to Windows Helper (`HVR.exe` `/ws/ssh`)
 * signed with the user's pairing token over HMAC-SHA256 (`ts\nWS\n/ws/ssh\nnonce`).
 */
export async function buildSignedHelperWsUrl(
  port: number,
  pairingToken: string,
  wsPath = '/ws/ssh',
): Promise<string> {
  const encoder = new TextEncoder();
  const ts = Math.floor(Date.now() / 1000);
  const nonce = randomNonceHex();
  const canonical = `${ts}\nWS\n${wsPath}\n${nonce}`;
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(pairingToken.trim()),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(canonical));
  const sigHex = Array.from(new Uint8Array(signature), (b) => b.toString(16).padStart(2, '0')).join('');
  return `ws://127.0.0.1:${port}${wsPath}?ts=${ts}&nonce=${encodeURIComponent(nonce)}&sig=${encodeURIComponent(sigHex)}`;
}
