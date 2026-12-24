/**
 * The object returned by createBolyraTools() must be safe to spread into
 * the `tools` option of generateText(), next to an application's own tools.
 *
 * In 0.1.0 the getLastBundle / getLastAuthHeader helpers were own enumerable
 * properties, so a spread copied them into `tools` and AI SDK 4 threw while
 * treating them as tool definitions.
 */

import { generateText, tool } from 'ai';
import { MockLanguageModelV1 } from 'ai/test';
import { z } from 'zod';
import { createBolyraTools } from '../src/tools';
import { createDevIdentities } from '@bolyra/sdk';

const TOOL_NAMES = [
  'bolyra_authenticate',
  'bolyra_check_permissions',
  'bolyra_credential_info',
  'bolyra_delegate',
];

async function devTools() {
  const { agent } = await createDevIdentities();
  return createBolyraTools({ credential: agent, devMode: true });
}

describe('createBolyraTools() result spread into generateText()', () => {
  it('sends exactly the four Bolyra tools plus the application tool', async () => {
    const bolyraTools = await devTools();
    const myAppTools = {
      app_echo: tool({
        description: 'Echo a string.',
        parameters: z.object({ text: z.string() }),
        execute: async ({ text }) => ({ text }),
      }),
    };

    let sentNames: string[] | undefined;
    const model = new MockLanguageModelV1({
      doGenerate: async (options) => {
        if (options.mode.type === 'regular') {
          sentNames = (options.mode.tools ?? []).map((t) => t.name);
        }
        return {
          rawCall: { rawPrompt: null, rawSettings: {} },
          finishReason: 'stop',
          usage: { promptTokens: 1, completionTokens: 1 },
          text: 'ok',
        };
      },
    });

    await generateText({
      model,
      tools: { ...bolyraTools, ...myAppTools },
      prompt: 'hello',
    });

    expect([...(sentNames ?? [])].sort()).toEqual([...TOOL_NAMES, 'app_echo'].sort());
  });

  it('enumerates only the four tool definitions', async () => {
    const bolyraTools = await devTools();
    expect(Object.keys(bolyraTools).sort()).toEqual(TOOL_NAMES);
    expect(Object.keys({ ...bolyraTools }).sort()).toEqual(TOOL_NAMES);
  });

  it('keeps the helpers callable on the returned object', async () => {
    const bolyraTools = await devTools();
    expect(bolyraTools.getLastBundle()).toBeNull();
    expect(bolyraTools.getLastAuthHeader()).toBeNull();

    await bolyraTools.bolyra_authenticate.execute(
      {},
      { toolCallId: 'call-1', messages: [] },
    );

    expect(bolyraTools.getLastBundle()).not.toBeNull();
    expect(bolyraTools.getLastAuthHeader()).toMatch(/^Bolyra /);
  });

  it('keeps both helpers working when detached, after a call through a spread copy', async () => {
    const bolyraTools = await devTools();
    const { getLastBundle, getLastAuthHeader } = bolyraTools;
    const copy = { ...bolyraTools };
    await copy.bolyra_authenticate.execute({}, { toolCallId: 'call-1', messages: [] });
    expect(getLastBundle()).not.toBeNull();
    expect(getLastAuthHeader()).toMatch(/^Bolyra /);
  });

  it('keeps separate state per createBolyraTools() call', async () => {
    const first = await devTools();
    const second = await devTools();
    await first.bolyra_authenticate.execute({}, { toolCallId: 'call-1', messages: [] });
    expect(first.getLastBundle()).not.toBeNull();
    expect(first.getLastAuthHeader()).not.toBeNull();
    expect(second.getLastBundle()).toBeNull();
    expect(second.getLastAuthHeader()).toBeNull();
  });
});
