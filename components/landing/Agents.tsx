import React from 'react';
import { Box } from '@mui/material';
import { SITE_URL } from '@/lib/site';
import { scansADay } from '@/lib/limits';
import { SH } from '@/lib/ui/theme/tokens';
import { eyebrowSx, h2Sx, subSx } from '@/lib/ui/theme/styles';
import { WindowDots } from '@/components/reportParts';
import { CopyButton } from '@/components/CopyButton';
import { Section } from '@/components/landing/common';

type Tok = 'c' | 'k' | 's' | 'n' | 'v' | 'p';
const TOKEN_COLOR: Record<Tok, string> = {
  c: SH.codeComment,
  k: SH.mint,
  s: SH.sand,
  n: SH.sky,
  v: SH.violet,
  p: SH.code,
};

/** One code line as [token, text] pairs. */
type Line = [Tok, string][];

function codeLines(apiBase: string): Line[] {
  return [
    [['c', '# 1. Ask for a free quick scan. No key, no signup.']],
    [
      ['k', 'curl'],
      ['p', ` -X POST ${apiBase}/api/scan \\`],
    ],
    [
      ['p', '  -H '],
      ['s', '"content-type: application/json"'],
      ['p', ' \\'],
    ],
    [
      ['p', '  -d '],
      ['s', `'{"url":"https://staging.your-app.com"}'`],
    ],
    [['c', `# ${scansADay()} per IP by default, so keep it to pre-deploy checks`]],
    [],
    [['c', '# 2. Read the JSON; block the deploy if the score is too low']],
    [
      ['p', '{ '],
      ['v', '"report"'],
      ['p', ': { '],
      ['v', '"summary"'],
      ['p', ': { '],
      ['v', '"score"'],
      ['p', ': 41, '],
      ['v', '"critical"'],
      ['p', ': 1 },'],
    ],
    [
      ['p', '              '],
      ['v', '"findings"'],
      ['p', ': [ … ] } }'],
    ],
  ];
}

/** MCP client config and the CLI one-liner. */
function toolingLines(apiBase: string): Line[] {
  return [
    [['c', '# MCP: Claude Code (no key; same per-IP limit)']],
    [
      ['k', 'claude'],
      ['p', ` mcp add --transport http deploylens ${apiBase}/api/mcp`],
    ],
    [],
    [['c', '# MCP: Cursor (.cursor/mcp.json) or VS Code (.mcp.json)']],
    [
      ['p', '{ '],
      ['v', '"mcpServers"'],
      ['p', ': { '],
      ['v', '"deploylens"'],
      ['p', ': { '],
      ['v', '"type"'],
      ['p', ': '],
      ['s', '"http"'],
      ['p', ', '],
      ['v', '"url"'],
      ['p', ': '],
      ['s', `"${apiBase}/api/mcp"`],
      ['p', ' } } }'],
    ],
    [],
    [['c', '# CLI, from a clone (not on npm yet): exit 1 on a high finding']],
    [
      ['k', 'node'],
      ['p', ' bin/deploylens.mjs https://staging.your-app.com --fail-on high'],
    ],
  ];
}

const CodeSample: React.FC<{
  lines: Line[];
  fileName: string;
  ariaLabel: string;
  copyLabel: string;
}> = ({ lines, fileName, ariaLabel, copyLabel }) => {
  const plainText = lines.map((line) => line.map(([, text]) => text).join('')).join('\n');

  return (
    <Box
      sx={{
        borderRadius: '18px',
        background: SH.codeBg,
        border: `1px solid ${SH.line2}`,
        overflow: 'hidden',
        boxShadow: '0 24px 60px rgba(0,0,0,.45)',
      }}
    >
      <Box
        sx={{
          display: 'flex',
          // Wrap rather than clip: on a 320 px phone the button drops under the file name.
          flexWrap: 'wrap',
          gap: '7px 12px',
          alignItems: 'center',
          justifyContent: 'space-between',
          px: '16px',
          py: '10px',
          borderBottom: `1px solid ${SH.line}`,
          background: SH.bg2,
          fontSize: '12.5px',
          color: SH.muted,
          fontFamily: SH.mono,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: '7px', minWidth: 0 }}>
          <WindowDots />
          <Box component="span" sx={{ ml: '8px', overflowWrap: 'anywhere' }}>
            {fileName}
          </Box>
        </Box>
        <CopyButton text={plainText} label={copyLabel} compact />
      </Box>
      <Box
        component="pre"
        tabIndex={0}
        aria-label={ariaLabel}
        sx={{
          m: 0,
          px: '20px',
          py: '18px',
          // Wrap long lines (the API URL) instead of growing past the card and clipping.
          whiteSpace: 'pre-wrap',
          overflowWrap: 'anywhere',
          minWidth: 0,
          overflowX: 'auto',
          fontFamily: SH.mono,
          fontSize: '12.8px',
          lineHeight: 1.7,
          color: SH.code,
        }}
      >
        <code>
          {lines.map((line, i) => (
            <React.Fragment key={i}>
              {line.map(([tok, text], j) =>
                tok === 'p' ? (
                  <React.Fragment key={j}>{text}</React.Fragment>
                ) : (
                  <span key={j} style={{ color: TOKEN_COLOR[tok] }}>
                    {text}
                  </span>
                ),
              )}
              {'\n'}
            </React.Fragment>
          ))}
        </code>
      </Box>
    </Box>
  );
};

const Pillar: React.FC<{ icon: string; title: string; children: React.ReactNode }> = ({
  icon,
  title,
  children,
}) => (
  <Box component="li" sx={{ display: 'flex', gap: '14px' }}>
    <Box
      component="span"
      aria-hidden
      sx={{
        width: 38,
        height: 38,
        borderRadius: '11px',
        background: SH.mintDim,
        color: SH.mint,
        display: 'grid',
        placeItems: 'center',
        flexShrink: 0,
        fontWeight: 800,
        fontFamily: SH.mono,
        fontSize: '13px',
      }}
    >
      {icon}
    </Box>
    <Box>
      <Box component="h3" sx={{ m: 0, fontSize: '16px', letterSpacing: '-0.02em' }}>
        {title}
      </Box>
      <Box component="p" sx={{ m: 0, fontSize: '14px', color: SH.muted }}>
        {children}
      </Box>
    </Box>
  </Box>
);

/** "For AI agents": the free endpoint and a code sample. */
export const AgentsSection: React.FC = () => {
  const apiBase = SITE_URL;

  return (
    <Section
      id="agents"
      innerSx={{
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: '1fr 1.1fr' },
        gap: '44px',
        alignItems: 'center',
        '& > *': { minWidth: 0 },
      }}
    >
      <Box>
        <Box sx={eyebrowSx}>For AI agents</Box>
        <Box component="h2" id="agents-heading" sx={h2Sx}>
          Your coding agent can scan before it deploys.
        </Box>
        <Box component="p" sx={subSx}>
          Agents and CI can call the free scan endpoint with a URL and get JSON back. No account or
          API key.
        </Box>
        <Box
          component="ul"
          sx={{ display: 'grid', gap: '16px', mt: '26px', mb: 0, p: 0, listStyle: 'none' }}
        >
          <Pillar icon="0" title="Free endpoint">
            <Box component="code" sx={{ fontFamily: SH.mono, fontSize: '12.5px' }}>
              POST /api/scan
            </Box>{' '}
            with <code>{'{"url": …}'}</code>, limited to {scansADay()} per IP address by default.
          </Pillar>
          <Pillar icon="M" title="MCP server, CLI and GitHub Action">
            Add <code>/api/mcp</code> to Claude Code, Cursor or VS Code, run the CLI in a script, or
            gate a pull request with the Action. Same free scan, same per-IP limit.
          </Pillar>
          <Pillar icon="{}" title="Structured JSON">
            Score, severity counts and a fix per finding, ready for the agent to act on.
          </Pillar>
        </Box>
      </Box>
      <Box sx={{ display: 'grid', gap: '20px', minWidth: 0 }}>
        <CodeSample
          lines={codeLines(apiBase)}
          fileName="deploy-check.sh"
          ariaLabel="Example: an agent calling the free scan endpoint"
          copyLabel="Copy snippet"
        />
        <CodeSample
          lines={toolingLines(apiBase)}
          fileName="mcp-and-cli.txt"
          ariaLabel="Example: the MCP server configuration and the command-line tool"
          copyLabel="Copy setup"
        />
      </Box>
    </Section>
  );
};
