/** @type {import('ts-jest').JestConfigWithTsJest} */
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  testMatch: ['<rootDir>/test/**/*.test.ts'],
  // The first call in a test file builds the circomlibjs primitives. The
  // real-proof suites run in parallel with everything else and load the
  // runner, and under that load cold start alone has exceeded jest's 5 s
  // default in CI. Suites that need longer set their own value.
  testTimeout: 30_000,
  moduleFileExtensions: ['ts', 'js', 'json'],
};
