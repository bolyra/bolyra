import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { artifactMode, missingArtifacts, REQUIRED_ARTIFACTS } from './circuit-artifacts';

describe('circuit artifact gating for the real-proof suites', () => {
  let dir: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bolyra-artifacts-'));
  });

  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function write(file: string): void {
    fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    fs.writeFileSync(path.join(dir, file), '');
  }

  it('reports every required file when the directory is empty', () => {
    expect(missingArtifacts('handshake', dir)).toEqual(REQUIRED_ARTIFACTS.handshake);
    expect(missingArtifacts('delegation', dir)).toEqual(REQUIRED_ARTIFACTS.delegation);
  });

  it('reports nothing once every required file exists', () => {
    for (const file of REQUIRED_ARTIFACTS.delegation) write(file);
    expect(missingArtifacts('delegation', dir)).toEqual([]);
    expect(missingArtifacts('handshake', dir)).toEqual(REQUIRED_ARTIFACTS.handshake);
  });

  it('names the one file that is absent', () => {
    for (const file of REQUIRED_ARTIFACTS.handshake.slice(1)) write(file);
    expect(missingArtifacts('handshake', dir)).toEqual([REQUIRED_ARTIFACTS.handshake[0]]);
  });

  it('runs with artifacts, skips locally without them, and fails under CI without them', () => {
    expect(artifactMode([], false)).toBe('run');
    expect(artifactMode([], true)).toBe('run');
    expect(artifactMode(['x.zkey'], false)).toBe('skip');
    expect(artifactMode(['x.zkey'], true)).toBe('fail');
  });
});
