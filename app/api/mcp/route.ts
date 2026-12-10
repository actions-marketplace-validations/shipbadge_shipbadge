import { handleMcpPost, methodNotAllowed } from '../../../lib/server/mcp';
import { POST as scanPost } from '../scan/route';
import { readCappedBody } from '../../../lib/server/body';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60;

/** Remote MCP server (Streamable HTTP, stateless). See lib/server/mcp.ts and the README. */
export async function POST(request: Request): Promise<Response> {
  return handleMcpPost(request, { scan: scanPost, readBody: readCappedBody });
}

export const GET = methodNotAllowed;
export const DELETE = methodNotAllowed;
