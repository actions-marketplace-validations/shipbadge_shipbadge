import 'server-only';

/**
 * Read the request body as text, refusing more than `maxBytes`. The stream is cancelled at the cap,
 * so a missing or false Content-Length cannot make us buffer a large body. Returns null when over.
 */
export async function readCappedBody(request: Request, maxBytes: number): Promise<string | null> {
  if (!request.body) return '';
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return '';
  }
  return Buffer.concat(chunks).toString('utf8');
}
