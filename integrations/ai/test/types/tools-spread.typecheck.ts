/**
 * Compile-only check, run by `npm run typecheck` (tsconfig.typetest.json).
 * It is not a jest test.
 *
 * The documented usage must typecheck: the createBolyraTools() result spread
 * into the `tools` option of generateText(). The helpers must stay typed on
 * the returned object and must not appear in the spread.
 */

import { generateText, tool, type LanguageModelV1 } from 'ai';
import { z } from 'zod';
import type { BolyraProofBundle } from '@bolyra/mcp';
// Through the public barrel, as a consumer imports it.
import { createBolyraTools } from '../../src';
import type { BolyraToolAccessors, BolyraToolsConfig } from '../../src';

declare const config: BolyraToolsConfig;
declare const model: LanguageModelV1;

const bolyraTools = createBolyraTools(config);
const myAppTools = {
  app_echo: tool({
    description: 'Echo a string.',
    parameters: z.object({ text: z.string() }),
    execute: async ({ text }) => ({ text }),
  }),
};

export async function documentedUsage(): Promise<void> {
  await generateText({
    model,
    tools: { ...bolyraTools, ...myAppTools },
    prompt: 'hello',
  });
}

// The helpers stay on the returned object, with their types.
export const header: string | null = bolyraTools.getLastAuthHeader();
export const bundle: BolyraProofBundle | null = bolyraTools.getLastBundle();
export const accessors: BolyraToolAccessors = bolyraTools;

// The spread carries the tools and not the helpers.
const spread = { ...bolyraTools };
export const authenticate = spread.bolyra_authenticate;
// @ts-expect-error getLastBundle is not part of the spread
spread.getLastBundle;
// @ts-expect-error getLastAuthHeader is not part of the spread
spread.getLastAuthHeader;
