// Reads VSRMark v1 watermarks (github.com/Cognitive-Proof/VSRMark): one byte per variation selector, in blocks of
// "VSR1", version 1, a 2-byte length, the payload and its CRC-32. Utopia's signers put the manifest's UUID in it.

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i
const SELECTORS = /[\u{fe00}-\u{fe0f}\u{e0100}-\u{e01ef}]/gu

function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff
  for (const byte of bytes) {
    crc ^= byte
    for (let bit = 0; bit < 8; bit++) crc = crc & 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1
  }
  return (crc ^ 0xffffffff) >>> 0
}

const byteOf = (selector: string) => {
  const code = selector.codePointAt(0)!
  return code <= 0xfe0f ? code - 0xfe00 : code - 0xe0100 + 16
}

export const stripSelectors = (text: string) => text.replace(SELECTORS, '')

/** The distinct manifest UUIDs watermarked into the text, in order of appearance. */
export function findWatermarks(text: string): string[] {
  const hidden = Uint8Array.from(text.match(SELECTORS) ?? [], byteOf)
  const found = new Set<string>()
  for (let i = 0; i + 11 <= hidden.length; i++) {
    if (hidden[i] !== 0x56 || hidden[i + 1] !== 0x53 || hidden[i + 2] !== 0x52 || hidden[i + 3] !== 0x31 || hidden[i + 4] !== 1) continue
    const end = i + 7 + ((hidden[i + 5] << 8) | hidden[i + 6])
    if (end + 4 > hidden.length) continue
    if (new DataView(hidden.buffer).getUint32(end) !== crc32(hidden.subarray(i, end))) continue
    const value = new TextDecoder().decode(hidden.subarray(i + 7, end))
    if (UUID.test(value)) found.add(value.toLowerCase())
    i = end + 3
  }
  return [...found]
}
