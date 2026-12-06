/**
 * Circuit artifacts for the real-proof suites.
 *
 * `circuits/build` is gitignored, so a checkout without a Circom build has
 * no artifacts. Locally that skips the real-proof suites. Under CI it fails
 * them: a suite that silently skips in CI proves nothing about the code.
 * CI materializes the artifacts from `@bolyra/circuits` and points
 * BOLYRA_CIRCUITS_DIR at them.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

export const CIRCUIT_DIR = path.resolve(
  process.env.BOLYRA_CIRCUITS_DIR ?? path.join(__dirname, '../../circuits/build'),
);

/** Files the SDK reads to prove and verify, relative to the circuit directory. */
export const REQUIRED_ARTIFACTS: Record<'handshake' | 'delegation', string[]> = {
  handshake: [
    'HumanUniqueness_js/HumanUniqueness.wasm',
    'HumanUniqueness_final.zkey',
    'HumanUniqueness_vkey.json',
    'AgentPolicy_js/AgentPolicy.wasm',
    'AgentPolicy_final.zkey',
    'AgentPolicy_groth16_vkey.json',
  ],
  delegation: [
    'Delegation_js/Delegation.wasm',
    'Delegation_final.zkey',
    'Delegation_groth16_vkey.json',
  ],
};

export function missingArtifacts(
  kind: keyof typeof REQUIRED_ARTIFACTS,
  dir: string = CIRCUIT_DIR,
): string[] {
  return REQUIRED_ARTIFACTS[kind].filter((file) => !fs.existsSync(path.join(dir, file)));
}

export type ArtifactMode = 'run' | 'skip' | 'fail';

/** What a real-proof suite does given what is missing and whether this is CI. */
export function artifactMode(missing: string[], ci: boolean): ArtifactMode {
  if (missing.length === 0) return 'run';
  return ci ? 'fail' : 'skip';
}

/**
 * `describe` for a suite that generates real proofs: runs when the artifacts
 * exist, skips locally without them, and fails under CI without them.
 */
export function describeWithArtifacts(
  kind: keyof typeof REQUIRED_ARTIFACTS,
  name: string,
  fn: () => void,
): void {
  const missing = missingArtifacts(kind);
  const mode = artifactMode(missing, Boolean(process.env.CI));
  if (mode === 'run') {
    describe(name, fn);
  } else if (mode === 'skip') {
    describe.skip(name, fn);
  } else {
    describe(name, () => {
      it('has the circuit artifacts it needs', () => {
        throw new Error(
          `Circuit artifacts are required in CI but missing from ${CIRCUIT_DIR}:\n` +
            missing.map((file) => `  ${file}`).join('\n') +
            '\nMaterialize them from @bolyra/circuits and set BOLYRA_CIRCUITS_DIR.',
        );
      });
    });
  }
}
