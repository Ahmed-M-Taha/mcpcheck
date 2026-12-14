#!/usr/bin/env node
import { main } from '../src/cli.js';

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error) => {
    console.error(`mcpcheck: unexpected error: ${error?.stack ?? error}`);
    process.exitCode = 2;
  });
