#!/usr/bin/env node
// Runs the CLI from this repository checkout (the published package lives in packages/cli).
import { main } from '../packages/cli/src/cli.mjs';

process.exitCode = await main(process.argv.slice(2));
