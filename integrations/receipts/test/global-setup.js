'use strict';
// Builds dist/ once before any Jest worker starts. The CLI tests run the built entry points the
// package's bin field ships; building here, not in each suite, keeps parallel workers from
// rewriting dist/ under one another.
const { execFileSync } = require('child_process');
const path = require('path');

module.exports = async function globalSetup() {
  const root = path.resolve(__dirname, '..');
  execFileSync(process.execPath, [require.resolve('typescript/bin/tsc'), '-p', 'tsconfig.json'], { cwd: root, stdio: 'inherit' });
};
