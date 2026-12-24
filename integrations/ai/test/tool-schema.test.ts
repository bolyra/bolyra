/**
 * What the model actually receives for each Bolyra tool.
 *
 * The other tool tests call `execute()` directly, which never exercises the
 * AI SDK's Zod-to-JSON-Schema conversion. A dependency combination that drops
 * the declared fields during that conversion (Zod 4 beside AI SDK 4 does)
 * would leave every other test green while the model sees parameterless tools.
 */

import { generateText } from 'ai';
import { MockLanguageModelV1 } from 'ai/test';
import { createBolyraTools } from '../src/tools';
import { createDevIdentities } from '@bolyra/sdk';

interface SentTool {
  name: string;
  parameters: { type?: string; properties?: Record<string, { type?: string }>; required?: string[] };
}

async function toolsSentToModel(): Promise<Record<string, SentTool['parameters']>> {
  const { agent } = await createDevIdentities();
  // Only the four tool definitions go to the SDK. The object returned by
  // createBolyraTools() also carries getLastBundle / getLastAuthHeader, and
  // AI SDK 4 treats every key in `tools` as a tool definition.
  const { bolyra_authenticate, bolyra_delegate, bolyra_check_permissions, bolyra_credential_info } =
    createBolyraTools({ credential: agent, devMode: true });
  const tools = { bolyra_authenticate, bolyra_delegate, bolyra_check_permissions, bolyra_credential_info };

  let sent: SentTool[] | undefined;
  const model = new MockLanguageModelV1({
    doGenerate: async (options) => {
      if (options.mode.type === 'regular') sent = options.mode.tools as SentTool[] | undefined;
      return {
        rawCall: { rawPrompt: null, rawSettings: {} },
        finishReason: 'stop',
        usage: { promptTokens: 1, completionTokens: 1 },
        text: 'ok',
      };
    },
  });

  await generateText({ model, tools, prompt: 'hello' });
  if (!sent) throw new Error('the model received no tools');
  return Object.fromEntries(sent.map((t) => [t.name, t.parameters]));
}

describe('tool parameter schemas as the model receives them', () => {
  let sent: Record<string, SentTool['parameters']>;

  beforeAll(async () => {
    sent = await toolsSentToModel();
  });

  it('sends all four tools', () => {
    expect(Object.keys(sent).sort()).toEqual([
      'bolyra_authenticate',
      'bolyra_check_permissions',
      'bolyra_credential_info',
      'bolyra_delegate',
    ]);
  });

  it('bolyra_authenticate keeps its optional nonce', () => {
    const p = sent.bolyra_authenticate;
    expect(p.type).toBe('object');
    expect(p.properties?.nonce?.type).toBe('string');
    expect(p.required ?? []).not.toContain('nonce');
  });

  it('bolyra_delegate keeps both required numbers', () => {
    const p = sent.bolyra_delegate;
    expect(p.type).toBe('object');
    expect(p.properties?.permissions?.type).toBe('number');
    expect(p.properties?.ttlSeconds?.type).toBe('number');
    expect([...(p.required ?? [])].sort()).toEqual(['permissions', 'ttlSeconds']);
  });

  it('bolyra_check_permissions keeps its required permission name', () => {
    const p = sent.bolyra_check_permissions;
    expect(p.type).toBe('object');
    expect(p.properties?.permission?.type).toBe('string');
    expect(p.required).toEqual(['permission']);
  });

  it('bolyra_credential_info is an object with no parameters', () => {
    const p = sent.bolyra_credential_info;
    expect(p.type).toBe('object');
    expect(Object.keys(p.properties ?? {})).toEqual([]);
  });
});
