import { SITE_URL } from './site';
import { MCP_PROTOCOL_VERSIONS, MCP_SERVER_VERSION } from './server/mcp';

/**
 * The MCP Server Card (SEP-2127) for the remote server: identity and where to connect, nothing
 * about tools (the card format leaves primitives to the live protocol). Served at
 * `<mcp url>/server-card` and linked from /.well-known/ai-catalog.json.
 */
export const SERVER_CARD_MEDIA_TYPE = 'application/mcp-server-card+json';
export const SERVER_CARD_URL = `${SITE_URL}/api/mcp/server-card`;

export function serverCard() {
  return {
    $schema: 'https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json',
    // The MCP registry entry's name; the card must match it.
    name: 'com.shipbadge/shipbadge',
    title: 'Shipbadge',
    version: MCP_SERVER_VERSION,
    description:
      'Free passive exposure scan for public sites, built for AI coding agents. No account or key; rate limited per IP address.',
    websiteUrl: SITE_URL,
    repository: { url: 'https://github.com/shipbadge/shipbadge', source: 'github' },
    remotes: [
      {
        type: 'streamable-http',
        url: `${SITE_URL}/api/mcp`,
        supportedProtocolVersions: MCP_PROTOCOL_VERSIONS,
      },
    ],
  };
}
