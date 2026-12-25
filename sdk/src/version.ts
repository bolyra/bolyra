/**
 * The published version of this package.
 *
 * Must equal `version` in `sdk/package.json`. `test/envelope.test.ts` fails
 * when the two differ, so a release that bumps one without the other cannot
 * pass CI. Kept as a constant (not read from package.json at runtime) so the
 * compiled layout under `dist/` does not depend on where package.json sits.
 */
export const SDK_VERSION = '0.6.2';
