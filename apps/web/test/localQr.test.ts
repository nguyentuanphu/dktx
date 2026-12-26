import test from 'node:test';
import assert from 'node:assert/strict';
import { generateQrMatrix, qrMatrixToSvgDataUrl } from '../src/utils/localQr.js';

const EXPECTED_FORMAT_BITS = 0b111011111000100; // ECC-L (01) + mask 0 (000)

const ALIGNMENT_POSITIONS: readonly number[][] = [
  [],
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
];

const TOTAL_DATA_CODEWORDS_L = [0, 19, 34, 55, 80, 108, 136, 156, 194, 232, 274];
const EC_CODEWORDS_L = [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18];
const NUM_BLOCKS_L = [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4];

function readFormatCopy1(grid: boolean[][]): number {
  let bits = 0;
  for (let i = 0; i < 6; i += 1) bits = (bits << 1) | (grid[8][i] ? 1 : 0);
  bits = (bits << 1) | (grid[8][7] ? 1 : 0);
  bits = (bits << 1) | (grid[8][8] ? 1 : 0);
  bits = (bits << 1) | (grid[7][8] ? 1 : 0);
  for (let i = 9; i < 15; i += 1) bits = (bits << 1) | (grid[14 - i][8] ? 1 : 0);
  return bits;
}

function readFormatCopy2(grid: boolean[][]): number {
  const size = grid.length;
  let bits = 0;
  for (let i = 14; i >= 8; i -= 1) {
    bits = (bits << 1) | (grid[size - 15 + i][8] ? 1 : 0);
  }
  for (let i = 7; i >= 0; i -= 1) {
    bits = (bits << 1) | (grid[8][size - 1 - i] ? 1 : 0);
  }
  return bits;
}

function buildFunctionMask(version: number, size: number): boolean[][] {
  const isFunc: boolean[][] = Array.from({ length: size }, () => Array(size).fill(false));
  const markFinder = (r0: number, c0: number) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r >= 0 && r < size && c >= 0 && c < size) isFunc[r][c] = true;
      }
    }
  };
  markFinder(0, 0);
  markFinder(0, size - 7);
  markFinder(size - 7, 0);

  for (let i = 8; i < size - 8; i += 1) {
    isFunc[6][i] = true;
    isFunc[i][6] = true;
  }
  isFunc[size - 8][8] = true;

  for (const r0 of ALIGNMENT_POSITIONS[version]) {
    for (const c0 of ALIGNMENT_POSITIONS[version]) {
      if ((r0 <= 8 && c0 <= 8) || (r0 <= 8 && c0 >= size - 9) || (r0 >= size - 9 && c0 <= 8)) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) isFunc[r0 + dr][c0 + dc] = true;
      }
    }
  }

  for (let i = 0; i < 9; i += 1) {
    if (i !== 6) {
      isFunc[8][i] = true;
      isFunc[i][8] = true;
    }
  }
  for (let i = 0; i < 8; i += 1) {
    isFunc[8][size - 1 - i] = true;
    isFunc[size - 1 - i][8] = true;
  }
  if (version >= 7) {
    for (let i = 0; i < 6; i += 1) {
      for (let j = 0; j < 3; j += 1) {
        isFunc[size - 11 + j][i] = true;
        isFunc[i][size - 11 + j] = true;
      }
    }
  }
  return isFunc;
}

function decodeQrBytePayload(grid: boolean[][]): string {
  const size = grid.length;
  const version = (size - 17) / 4;
  assert.equal(Number.isInteger(version), true);
  assert.equal(version >= 1 && version <= 10, true);

  const isFunc = buildFunctionMask(version, size);
  const rawBits: number[] = [];
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert += 1) {
      for (let j = 0; j < 2; j += 1) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (!isFunc[y][x]) {
          const masked = grid[y][x];
          const unmasked = (y + x) % 2 === 0 ? !masked : masked;
          rawBits.push(unmasked ? 1 : 0);
        }
      }
    }
  }

  const totalDataCw = TOTAL_DATA_CODEWORDS_L[version];
  const ecPerBlock = EC_CODEWORDS_L[version];
  const numBlocks = NUM_BLOCKS_L[version];
  const totalCw = totalDataCw + ecPerBlock * numBlocks;

  const interleaved = new Uint8Array(totalCw);
  for (let i = 0; i < totalCw; i += 1) {
    let val = 0;
    for (let b = 0; b < 8; b += 1) {
      val = (val << 1) | (rawBits[i * 8 + b] ?? 0);
    }
    interleaved[i] = val;
  }

  const shortBlockData = Math.floor(totalDataCw / numBlocks);
  const numLongBlocks = totalDataCw % numBlocks;
  const blocks: Uint8Array[] = [];
  for (let b = 0; b < numBlocks; b += 1) {
    const len = shortBlockData + (b >= numBlocks - numLongBlocks ? 1 : 0);
    blocks.push(new Uint8Array(len));
  }

  let idx = 0;
  const maxDataLen = shortBlockData + (numLongBlocks > 0 ? 1 : 0);
  for (let i = 0; i < maxDataLen; i += 1) {
    for (let b = 0; b < numBlocks; b += 1) {
      if (i < blocks[b].length) {
        blocks[b][i] = interleaved[idx++];
      }
    }
  }

  const dataBits: number[] = [];
  for (const blk of blocks) {
    for (const byte of blk) {
      for (let i = 7; i >= 0; i -= 1) dataBits.push((byte >>> i) & 1);
    }
  }

  let cursor = 0;
  const readBits = (len: number) => {
    let val = 0;
    for (let i = 0; i < len; i += 1) val = (val << 1) | dataBits[cursor++];
    return val;
  };

  const mode = readBits(4);
  assert.equal(mode, 0b0100, 'Expected Byte mode (0100)');
  const charCount = readBits(version <= 9 ? 8 : 16);
  const out = new Uint8Array(charCount);
  for (let i = 0; i < charCount; i += 1) out[i] = readBits(8);
  return new TextDecoder().decode(out);
}

test('localQr writes both format info copies, dark module, and 4-module quiet margin', () => {
  // Payloads spanning versions 1..10
  const payloads = [
    'http://100.64.0.10:8080',
    'otpauth://totp/HVR:admin?secret=JBSWY3DPEHPK3PXP&issuer=HVR',
    'otpauth://totp/HNMO-VPS-Remote:operator-long-account?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=HNMO%20VPS%20Remote&algorithm=SHA1&digits=6&period=30&note=0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ',
  ];

  for (const text of payloads) {
    const grid = generateQrMatrix(text);
    const size = grid.length;
    assert.equal(readFormatCopy1(grid), EXPECTED_FORMAT_BITS, `Copy 1 mismatch for ${text}`);
    assert.equal(readFormatCopy2(grid), EXPECTED_FORMAT_BITS, `Copy 2 mismatch for ${text}`);
    assert.equal(grid[size - 8][8], true, `Always-dark module missing for ${text}`);

    const dataUrl = qrMatrixToSvgDataUrl(text);
    const svg = decodeURIComponent(dataUrl.replace('data:image/svg+xml;utf8,', ''));
    const expectedViewBox = `viewBox="0 0 ${size + 8} ${size + 8}"`;
    assert.equal(svg.includes(expectedViewBox), true, `Expected quiet margin 4 (${expectedViewBox})`);
  }
});

test('localQr decodes short and long addresses back to the exact input text', () => {
  const shortAddr = 'http://100.64.0.10:8080';
  const longAddr =
    'otpauth://totp/HVR:admin@example-vps.ts.net?secret=NB2W45DFOIZA65DPNB2W45DFOIZA65DP&issuer=HNMO-VPS-Remote&algorithm=SHA1&digits=6&period=30&tag=production-singapore-arm64';

  const shortGrid = generateQrMatrix(shortAddr);
  const longGrid = generateQrMatrix(longAddr);

  assert.equal(decodeQrBytePayload(shortGrid), shortAddr);
  assert.equal(decodeQrBytePayload(longGrid), longAddr);
});
