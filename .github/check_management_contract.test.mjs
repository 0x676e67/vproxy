// First export both public documents with the current real program:
//   vproxy manage api-spec > session.json
//   vproxy manage api-spec --automation > automation.json
// Then set VPROXY_CONTRACT_SESSION and VPROXY_CONTRACT_AUTOMATION to those files
// and run node --test .github/check_management_contract.test.mjs. No database,
// key, certificate, server or network access is needed. Missing inputs fail;
// these tests never reconstruct the Rust export or silently skip its checks.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { readDocument, sharedContract, structure } from './check_management_contract.mjs';

function fixtures() {
  try {
    const session = process.env.VPROXY_CONTRACT_SESSION;
    const automation = process.env.VPROXY_CONTRACT_AUTOMATION;
    if (!session || !automation) throw new Error();
    return { browser: readDocument(session), automation: readDocument(automation) };
  } catch {
    // Do not echo an input document, a filesystem path or an I/O diagnostic.
    throw new Error('current public contract exports are required');
  }
}

const documents = fixtures();
const operations = '/api/v1/proxy/user-operations';
const execute = `${operations}/{id}/execute`;
const direct = '/api/v1/targets/{id}/proxy/changes';
const local = '/api/v1/proxy/changes';
const drain = '/api/v1/proxy/runtime/drain';
const remoteSecret = '/api/v1/targets/{id}/proxy/credentials/{resource}/secret';

function requestSchema(doc, route) {
  return doc.paths[route].post.requestBody.content['application/json'].schema;
}

function requestModel(doc, route) {
  return doc.components.schemas[requestSchema(doc, route).$ref.split('/').at(-1)];
}

function reject(audience, mutate) {
  const document = structuredClone(documents[audience]);
  mutate(document);
  assert.throws(() => structure(document, audience), { message: 'contract check failed' });
}

test('a real symlink or Windows junction entry still executes the bounded CLI', () => {
  let root;
  try {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'vproxy-contract-entry-'));
  } catch {
    throw new Error('bounded CLI alias fixture failed');
  }
  const alias = path.join(root, 'entry');
  try {
    fs.symlinkSync(path.dirname(fileURLToPath(import.meta.url)), alias, process.platform === 'win32' ? 'junction' : 'dir');
    const script = path.join(alias, 'check_management_contract.mjs');
    const invoke = automation => spawnSync(process.execPath, [script, process.env.VPROXY_CONTRACT_SESSION, automation], {
      encoding: 'utf8', timeout: 15_000, maxBuffer: 32_768, windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, NODE_OPTIONS: '' },
    });
    const passed = invoke(process.env.VPROXY_CONTRACT_AUTOMATION);
    assert.equal(passed.status, 0);
    assert.equal(passed.stderr, '');
    assert.equal(JSON.parse(passed.stdout).status, 'passed');
    const failed = invoke(path.join(root, 'missing.json'));
    assert.equal(failed.status, 1);
    assert.equal(failed.stdout, '');
    assert.deepEqual(JSON.parse(failed.stderr), { status: 'failed', phase: 'bounded-input' });
  } catch (error) {
    if (error && typeof error === 'object' && 'code' in error) throw new Error('bounded CLI alias fixture failed');
    throw error;
  } finally {
    // Only unlink this exact alias and remove our now-empty temporary parent.
    // Never recursively traverse the junction into the source directory.
    try {
      if (fs.existsSync(alias)) fs.unlinkSync(alias);
      fs.rmdirSync(root);
    } catch {
      throw new Error('bounded CLI alias cleanup failed');
    }
  }
});

test('automation is limited to the local user API and its scoped, non-secret writes', () => {
  for (const mutate of [
    doc => { doc.paths[direct] = documents.browser.paths[direct]; },
    doc => { doc.paths[operations].post['x-vproxy-required-scope'] = 'users:read'; },
    doc => { doc.paths[execute].post.security = []; },
    doc => { doc.paths[execute].post.parameters.push({ name: 'Cookie', in: 'header', schema: { type: 'string' } }); },
    doc => { doc.components.parameters.UserOperationOrigin.required = true; },
    doc => { doc.components.schemas.User['x-vproxy-sensitive'] = true; },
    doc => { doc.components.schemas.OperationChange.oneOf[0].properties.action.enum[0] = 'create_credential'; },
    doc => { doc.components.schemas.OperationResult.properties.payload = { type: 'object' }; },
  ]) reject('automation', mutate);
});

test('session writes keep Origin and CSRF together and never delegate credentials to automation', () => {
  for (const mutate of [
    doc => { doc.components.securitySchemes.Session.in = 'header'; },
    doc => { doc.paths[direct].post.security = [{ Session: [] }, { Csrf: [] }]; },
    doc => { doc.paths['/api/v1/notifications/webhook'].post.parameters = []; },
    doc => { doc.paths['/api/v1/proxy/credentials/{resource}/secret'].post.security = [{ Automation: [] }]; },
    doc => { doc.paths['/api/v1/proxy/users'].get.security = [{ Session: [], Automation: [] }]; },
    doc => { doc.components.schemas.Credential.properties.secret = { type: 'string' }; },
    doc => { doc.components.schemas.TlsLeafMetadata.properties.pem = { type: 'string' }; },
    doc => { doc.components.schemas.ProxyRuntimeStatus.properties.payload = { $ref: '#/components/schemas/ProxyPassword' }; },
  ]) reject('browser', mutate);
});

test('local and target requests retain the node, policy and registration assertions', () => {
  for (const mutate of [
    doc => { delete doc.paths[direct].post.responses['502']; },
    doc => { requestSchema(doc, direct).$ref = requestSchema(doc, local).$ref; },
    doc => { requestModel(doc, drain).required = ['runtime_id', 'request_id']; },
    doc => { requestModel(doc, direct).required = ['request']; },
    doc => { requestModel(doc, remoteSecret).properties.request.$ref = requestSchema(doc, drain).$ref; },
    doc => { requestModel(doc, local).properties.expected_node_id = { type: ['string', 'null'] }; },
  ]) reject('browser', mutate);
  reject('automation', doc => { requestModel(doc, operations).required = ['expected_epoch', 'expected_revision', 'change']; });
});

test('HEAD has the same authority and response metadata as GET, without a body', () => {
  reject('browser', doc => { doc.paths[operations].head.security = []; });
  reject('automation', doc => { delete doc.components.responses.HeadError.headers['WWW-Authenticate']; });
  reject('automation', doc => { doc.paths[operations].head.responses['200'].content = {}; });
  reject('automation', doc => { doc.paths[operations].head.requestBody = doc.paths[operations].post.requestBody; });
});

test('both exports resolve references locally and agree on shared schemas', () => {
  reject('browser', doc => { doc.components.schemas.User.properties.id.$ref = 'https://example.invalid/schema'; });
  reject('browser', doc => { doc.components.schemas.Unused = { type: 'array', items: { $ref: '#/components/schemas/Unused' } }; });
  reject('automation', doc => { delete doc.components.schemas.Revision; });
  const changed = structuredClone(documents.automation);
  changed.components.schemas.Name.maxLength--;
  structure(changed, 'automation');
  assert.throws(() => sharedContract(documents.browser, changed), { message: 'contract check failed' });
});
