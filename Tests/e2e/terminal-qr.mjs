// Reads the QR code finksafe-cli prints in the terminal (ANSI black on white, half blocks: two modules per character
// row) back into its text. The modules are exact, so no image processing and no error correction: a misread symbol
// yields garbage or null, which the caller's checks catch.
//   decodeTerminalQR(stdout) → string | null

const ECC_PER_BLOCK = [
  // L, M, Q, H for versions 1…20 (ISO/IEC 18004 table 9)
  [7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28],
  [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26],
  [13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30],
  [17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28],
];
const BLOCKS = [
  [1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8],
  [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16],
  [1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20],
  [1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25],
];
const FORMAT_BITS = [1, 0, 3, 2]; // L, M, Q, H as encoded in the format information
const ALPHANUMERIC = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
const MASKS = [
  (x, y) => (x + y) % 2 === 0,
  (x, y) => y % 2 === 0,
  (x) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

/** Dark modules from the terminal text: rows[y][x] = true for dark. */
function modulesFromTerminal(text) {
  const rows = [];
  for (const line of text.split('\n')) {
    if (!line.includes('\u001b[30;47m')) continue;
    const cells = [...line.replace(/\u001b\[[0-9;]*m/g, '')];
    rows.push(cells.map((cell) => cell === '█' || cell === '▀'), cells.map((cell) => cell === '█' || cell === '▄'));
  }
  return rows;
}

/** Crops to the symbol (its corners are finder patterns, so the dark bounding box is the symbol). */
function crop(rows) {
  let top = Infinity, left = Infinity, bottom = -1, right = -1;
  rows.forEach((row, y) =>
    row.forEach((dark, x) => {
      if (!dark) return;
      top = Math.min(top, y);
      bottom = Math.max(bottom, y);
      left = Math.min(left, x);
      right = Math.max(right, x);
    }),
  );
  if (bottom < 0 || bottom - top !== right - left) return null;
  return rows.slice(top, bottom + 1).map((row) => row.slice(left, right + 1));
}

function isFinderAt(grid, x0, y0) {
  for (let y = 0; y < 7; y += 1) {
    for (let x = 0; x < 7; x += 1) {
      const ring = Math.max(Math.abs(x - 3), Math.abs(y - 3));
      if (grid[y0 + y]?.[x0 + x] !== (ring !== 2)) return false;
    }
  }
  return true;
}

function alignmentPositions(version, size) {
  if (version === 1) return [];
  const count = Math.floor(version / 7) + 2;
  const step = Math.floor((version * 8 + count * 3 + 5) / (count * 4 - 4)) * 2;
  const result = [6];
  for (let pos = size - 7; result.length < count; pos -= step) result.splice(1, 0, pos);
  return result;
}

/** Modules that carry no data: finders + separators, timing, alignment, format and version information. */
function functionModules(version, size) {
  const fn = Array.from({ length: size }, () => new Array(size).fill(false));
  const mark = (x, y) => {
    if (x >= 0 && y >= 0 && x < size && y < size) fn[y][x] = true;
  };
  for (let i = 0; i < size; i += 1) mark(6, i), mark(i, 6);
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
    for (let dy = -4; dy <= 4; dy += 1) for (let dx = -4; dx <= 4; dx += 1) mark(cx + dx, cy + dy);
  }
  const align = alignmentPositions(version, size);
  const last = align.length - 1;
  align.forEach((cx, i) =>
    align.forEach((cy, j) => {
      if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) return;
      for (let dy = -2; dy <= 2; dy += 1) for (let dx = -2; dx <= 2; dx += 1) mark(cx + dx, cy + dy);
    }),
  );
  for (let i = 0; i <= 8; i += 1) mark(8, i), mark(i, 8);
  for (let i = 0; i < 8; i += 1) mark(size - 1 - i, 8), mark(8, size - 1 - i);
  if (version >= 7) {
    for (let i = 0; i < 18; i += 1) {
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      mark(a, b), mark(b, a);
    }
  }
  return fn;
}

/** Error correction level index (L, M, Q, H) and mask from the first copy of the format information. */
function readFormat(grid) {
  const bit = (x, y) => (grid[y][x] ? 1 : 0);
  let read = 0;
  for (let i = 0; i <= 5; i += 1) read |= bit(8, i) << i;
  read |= bit(8, 7) << 6;
  read |= bit(8, 8) << 7;
  read |= bit(7, 8) << 8;
  for (let i = 9; i < 15; i += 1) read |= bit(14 - i, 8) << i;
  for (let ecl = 0; ecl < 4; ecl += 1) {
    for (let mask = 0; mask < 8; mask += 1) {
      const data = (FORMAT_BITS[ecl] << 3) | mask;
      let rem = data;
      for (let i = 0; i < 10; i += 1) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
      if ((((data << 10) | rem) ^ 0x5412) === read) return { ecl, mask };
    }
  }
  return null;
}

function rawDataModules(version) {
  let result = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const count = Math.floor(version / 7) + 2;
    result -= (25 * count - 10) * count - 55;
    if (version >= 7) result -= 36;
  }
  return result;
}

/** Data codewords in block order (interleaving undone, error correction dropped). */
function dataCodewords(grid, version, ecl, mask) {
  const size = grid.length;
  const fn = functionModules(version, size);
  const bits = [];
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert += 1) {
      for (let j = 0; j < 2; j += 1) {
        const x = right - j;
        const y = ((right + 1) & 2) === 0 ? size - 1 - vert : vert;
        if (!fn[y][x]) bits.push(grid[y][x] !== MASKS[mask](x, y));
      }
    }
  }
  const raw = Math.floor(rawDataModules(version) / 8);
  const codewords = [];
  for (let i = 0; i < raw; i += 1) {
    let value = 0;
    for (let b = 0; b < 8; b += 1) value = (value << 1) | (bits[i * 8 + b] ? 1 : 0);
    codewords.push(value);
  }
  const blocks = BLOCKS[ecl][version - 1];
  const eccLength = ECC_PER_BLOCK[ecl][version - 1];
  const shortBlocks = blocks - (raw % blocks);
  const shortData = Math.floor(raw / blocks) - eccLength;
  const lengths = Array.from({ length: blocks }, (_, j) => shortData + (j < shortBlocks ? 0 : 1));
  const data = lengths.map(() => []);
  let index = 0;
  for (let i = 0; i <= shortData; i += 1) {
    for (let j = 0; j < blocks; j += 1) if (i < lengths[j]) data[j].push(codewords[index++]);
  }
  return data.flat();
}

/** Numeric, alphanumeric and byte segments (UTF-8); stops at the terminator. */
function parseSegments(codewords, version) {
  let position = 0;
  const total = codewords.length * 8;
  const read = (count) => {
    let value = 0;
    for (let i = 0; i < count; i += 1, position += 1) value = (value << 1) | ((codewords[position >> 3] >> (7 - (position & 7))) & 1);
    return value;
  };
  const sizeClass = version <= 9 ? 0 : version <= 26 ? 1 : 2;
  const bytes = [];
  while (position + 4 <= total) {
    const mode = read(4);
    if (mode === 0) break;
    if (mode === 4) {
      const count = read([8, 16, 16][sizeClass]);
      for (let i = 0; i < count; i += 1) bytes.push(read(8));
    } else if (mode === 2) {
      let count = read([9, 11, 13][sizeClass]);
      for (; count >= 2; count -= 2) {
        const pair = read(11);
        bytes.push(ALPHANUMERIC.charCodeAt(Math.floor(pair / 45)), ALPHANUMERIC.charCodeAt(pair % 45));
      }
      if (count === 1) bytes.push(ALPHANUMERIC.charCodeAt(read(6)));
    } else if (mode === 1) {
      let count = read([10, 12, 14][sizeClass]);
      for (; count >= 3; count -= 3) bytes.push(...Buffer.from(String(read(10)).padStart(3, '0')));
      if (count === 2) bytes.push(...Buffer.from(String(read(7)).padStart(2, '0')));
      if (count === 1) bytes.push(...Buffer.from(String(read(4))));
    } else if (mode === 7) {
      read(8); // ECI designator (UTF-8 assumed)
    } else {
      return null;
    }
  }
  return Buffer.from(bytes).toString('utf8');
}

export function decodeTerminalQR(text) {
  let grid = crop(modulesFromTerminal(text));
  if (!grid) return null;
  const size = grid.length;
  const version = (size - 17) / 4;
  if (!Number.isInteger(version) || version < 1 || version > 20) return null;
  // Upright: finders top left, top right, bottom left. A vertically flipped render has them bottom right instead.
  if (!isFinderAt(grid, size - 7, 0) && isFinderAt(grid, size - 7, size - 7)) grid = [...grid].reverse();
  if (!isFinderAt(grid, 0, 0) || !isFinderAt(grid, size - 7, 0) || !isFinderAt(grid, 0, size - 7)) return null;
  const format = readFormat(grid);
  if (!format) return null;
  return parseSegments(dataCodewords(grid, version, format.ecl, format.mask), version);
}
