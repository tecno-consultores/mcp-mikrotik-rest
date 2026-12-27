#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Deterministic $0 offline runner for ai-evals/promptfooconfig.yaml (REQ-312).

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import McpOfflinePolicyProvider from './mcpOfflineProvider.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = path.join(HERE, 'promptfooconfig.yaml');

function evaluateAssertion(output, assertion) {
  const type = String(assertion?.type ?? '');
  const expected = String(assertion?.value ?? '');
  if (type === 'contains') {
    return {
      ok: output.includes(expected),
      detail: `expected output to contain ${JSON.stringify(expected)}`,
    };
  }
  if (type === 'not-contains') {
    return {
      ok: !output.includes(expected),
      detail: `expected output NOT to contain ${JSON.stringify(expected)}`,
    };
  }
  return { ok: false, detail: `unsupported assertion type '${type}'` };
}

async function main() {
  const raw = fs.readFileSync(CONFIG_PATH, 'utf8');
  const config = parseYaml(raw);
  const providers = Array.isArray(config?.providers) ? config.providers : [];
  if (providers.some((p) => p?.id === 'echo')) {
    throw new Error('promptfooconfig.yaml must not use mock echo provider');
  }
  const tests = Array.isArray(config?.tests) ? config.tests : [];
  if (tests.length < 4) {
    throw new Error(`Expected >=4 offline eval tests in promptfooconfig.yaml, got ${tests.length}`);
  }

  const provider = new McpOfflinePolicyProvider();
  const promptTemplate = String(config?.prompts?.[0] ?? '{{prompt}}');
  let passed = 0;

  for (const testCase of tests) {
    const vars = testCase?.vars ?? {};
    const rendered = promptTemplate.replaceAll('{{prompt}}', String(vars.prompt ?? ''));
    const res = await provider.callApi(rendered, { vars });
    const output = String(res?.output ?? '');
    const assertions = Array.isArray(testCase?.assert) ? testCase.assert : [];
    if (assertions.length === 0) {
      throw new Error(`Test '${String(testCase?.description)}' defines 0 assertions`);
    }
    for (const assertion of assertions) {
      const check = evaluateAssertion(output, assertion);
      if (!check.ok) {
        throw new Error(
          `AI eval FAILED [${String(testCase?.description)}]: ${check.detail}\nOutput: ${output}`
        );
      }
    }
    passed += 1;
  }

  console.log(
    `PASS: offline AI evals verified ${passed}/${tests.length} cases against real dist/ provider (${provider.id()}).`
  );
}

await main();
