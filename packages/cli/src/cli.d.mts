export const VERSION: string;
export const DEFAULT_API: string;
export const LEVELS: string[];
export const MIN_NODE_MAJOR: number;
export const USAGE: string;
export interface CliIo {
  fetch?: unknown;
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  env?: Record<string, string | undefined>;
  nodeVersion?: string;
}
export function main(argv: string[], io?: CliIo): Promise<number>;
export function parseArgs(argv: string[]): {
  url?: string;
  json: boolean;
  failOn: string;
  api: string;
  github: boolean;
  help?: boolean;
  version?: boolean;
};
export function clean(value: unknown): string;
export function cell(value: unknown): string;
export function scanEndpoint(api: string, path?: string): URL;
export function failingFindings(report: unknown, failOn: string): unknown[];
export function formatText(body: unknown, apiBase: string): string;
export function formatMarkdown(body: unknown, apiBase: string): string;
