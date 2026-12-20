#!/usr/bin/env node
// Compare two real exports offline and compile their JSON Schemas.
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual, parseArgs } from 'node:util';

const MAX_BYTES = 2 * 1024 * 1024;
const DIALECT = 'https://json-schema.org/draft/2020-12/schema';
const METHODS = new Set(['get', 'head', 'post', 'put']);
const PATH_FIELDS = new Set(['summary', 'description', 'servers', 'parameters']);

// Automation grants only these local operations, even in the full export.
const OPERATIONS = '/api/v1/proxy/user-operations';
const AUTOMATION_PATHS = {
  '/api/v1/proxy/users': { get: 'users:read' },
  '/api/v1/proxy/users/search': { get: 'users:read' },
  [OPERATIONS]: { get: 'users:write', post: 'users:write' },
  [OPERATIONS + '/context']: { get: 'users:write' },
  [OPERATIONS + '/{id}']: { get: 'users:write' },
  [OPERATIONS + '/{id}/execute']: { post: 'users:write' },
};
const DIRECT = '/api/v1/proxy/changes';
const TARGET = '/api/v1/targets/{id}/proxy/changes';
const USER_ACTIONS = ['create_user', 'update_user', 'set_user_active', 'delete_user'];
const ID = 'AAAAAAAAAAAAAAAAAAAAAA';
const OTHER_ID = 'AQEBAQEBAQEBAQEBAQEBAQ';
let phase = 'arguments';

function requireCondition(value) {
  if (!value) throw new Error('contract check failed');
}

function object(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// Read at most MAX_BYTES + 1, even if a regular file grows after the stat.
// A symlink, special file, changed identity or concurrently changed file fails.
export function readDocument(filename) {
  const before = fs.lstatSync(filename, { bigint: true });
  requireCondition(before.isFile() && !before.isSymbolicLink());
  requireCondition(before.size > 0n && before.size <= BigInt(MAX_BYTES));
  const descriptor = fs.openSync(filename, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
  try {
    const opened = fs.fstatSync(descriptor, { bigint: true });
    requireCondition(opened.isFile() && opened.dev === before.dev && opened.ino === before.ino);
    const buffer = Buffer.alloc(MAX_BYTES + 1);
    let length = 0;
    while (length < buffer.length) {
      const received = fs.readSync(descriptor, buffer, length, buffer.length - length, null);
      if (received === 0) break;
      length += received;
    }
    const after = fs.fstatSync(descriptor, { bigint: true });
    requireCondition(length > 0 && length <= MAX_BYTES && BigInt(length) === opened.size);
    requireCondition(after.size === opened.size && after.mtimeNs === opened.mtimeNs && after.ctimeNs === opened.ctimeNs);
    const document = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, length)));
    requireCondition(object(document));
    return document;
  } finally {
    fs.closeSync(descriptor);
  }
}

function walk(value, visit) {
  const pending = [{ value, depth: 0 }];
  let count = 0;
  while (pending.length !== 0) {
    const next = pending.pop();
    requireCondition(++count <= 100_000 && next.depth <= 64);
    if (next.value === null || typeof next.value !== 'object') continue;
    visit(next.value);
    for (const child of Object.values(next.value)) pending.push({ value: child, depth: next.depth + 1 });
  }
}

function localReference(document, reference) {
  requireCondition(typeof reference === 'string' && reference.startsWith('#/'));
  const pointer = decodeURIComponent(reference.slice(2));
  let value = document;
  for (const encoded of pointer.split('/')) {
    requireCondition(!/~(?![01])/u.test(encoded));
    const name = encoded.replaceAll('~1', '/').replaceAll('~0', '~');
    requireCondition(value !== null && typeof value === 'object' && Object.hasOwn(value, name));
    value = value[name];
  }
  return value;
}

function dereference(document, value) {
  const seen = new Set();
  while (object(value) && Object.hasOwn(value, '$ref')) {
    requireCondition(!seen.has(value.$ref) && seen.size < 32);
    seen.add(value.$ref);
    value = localReference(document, value.$ref);
  }
  requireCondition(object(value));
  return value;
}

function checkSchemes(document, automation) {
  const schemes = document.components.securitySchemes;
  equalSet(Object.keys(schemes), automation ? ['Automation'] : ['Session', 'Csrf', 'Automation']);
  const { Automation, Session, Csrf } = schemes;
  requireCondition(Automation.type === 'http' && Automation.scheme === 'bearer' && Automation.bearerFormat === 'vpa1');
  if (!automation) {
    requireCondition(Session.type === 'apiKey' && Session.in === 'cookie' && Session.name === '__Host-vproxy-session');
    requireCondition(Csrf.type === 'apiKey' && Csrf.in === 'header' && Csrf.name === 'X-CSRF-Token');
  }
}

// An authenticated browser write requires both the session cookie and CSRF
// header. The shared routes also admit a bearer identity without an Origin.
function checkAccess(operation, route, method, combined, automation) {
  const shared = AUTOMATION_PATHS[route]?.[method === 'head' ? 'get' : method];
  const write = method === 'post' || method === 'put';
  const login = route === '/api/v1/auth/login' && method === 'post';
  const expected = [];
  if (!automation && !login) expected.push(write ? { Session: [], Csrf: [] } : { Session: [] });
  if (shared) expected.push({ Automation: [] });
  requireCondition(isDeepStrictEqual(operation.security, expected));
  if (automation) {
    requireCondition(shared && operation['x-vproxy-required-scope'] === shared);
    for (const field of combined.values()) {
      requireCondition(field.in !== 'cookie' && (field.in !== 'header' || field.name === 'Origin'));
    }
  }
  if (write) {
    requireCondition(combined.get('header:Origin')?.required === !shared);
    const body = operation.requestBody;
    requireCondition(object(body) && body.required === true);
    jsonContent(body);
  } else {
    requireCondition(!Object.hasOwn(operation, 'requestBody'));
  }
}

function parameters(document, values) {
  requireCondition(Array.isArray(values));
  const parameters = new Map();
  for (const value of values) {
    const parameter = dereference(document, value);
    requireCondition(typeof parameter.name === 'string' && parameter.name.length !== 0);
    requireCondition(['path', 'query', 'header', 'cookie'].includes(parameter.in));
    requireCondition(Object.hasOwn(parameter, 'schema'));
    if (parameter.in === 'path') requireCondition(parameter.required === true);
    const key = `${parameter.in}:${parameter.name}`;
    requireCondition(!parameters.has(key));
    parameters.set(key, parameter);
  }
  return parameters;
}

function equalSet(actual, expected) {
  requireCondition(isDeepStrictEqual([...actual].sort(), [...expected].sort()));
}

function schemaReference(value, name) {
  requireCondition(object(value) && isDeepStrictEqual(value, { $ref: `#/components/schemas/${name}` }));
}

function jsonContent(value, name) {
  requireCondition(object(value.content));
  equalSet(Object.keys(value.content), ['application/json']);
  const schema = value.content['application/json']?.schema;
  requireCondition(object(schema) && typeof schema.$ref === 'string' && schema.$ref.startsWith('#/components/schemas/'));
  if (name !== undefined) schemaReference(schema, name);
  return schema;
}

// Compare every status/header, including default error responses. A HEAD can
// perform a read, but must not acquire a request body or return response data.
function headMatches(document, item) {
  if (!Object.hasOwn(item, 'get')) return;
  const get = item.get;
  const head = item.head;
  requireCondition(object(head) && !Object.hasOwn(head, 'requestBody'));
  for (const key of ['security', 'parameters', 'x-vproxy-required-scope']) {
    requireCondition(isDeepStrictEqual(head[key], get[key]));
  }
  equalSet(Object.keys(head.responses), Object.keys(get.responses));
  for (const [status, value] of Object.entries(get.responses)) {
    const expected = { ...dereference(document, value) };
    delete expected.content;
    const actual = dereference(document, head.responses[status]);
    requireCondition(!Object.hasOwn(actual, 'content') && isDeepStrictEqual(actual, expected));
  }
}

function body(document, route) {
  return jsonContent(document.paths[route].post.requestBody);
}

function requiredField(document, ref, name) {
  const schema = dereference(document, ref);
  requireCondition(schema.required?.includes(name) && schema.additionalProperties === false);
  return schema.properties[name];
}

// Only the user action subset can cross the automation boundary. The actual
// schemas and their names are resolved from the exported handlers.
function checkCommands(document, automation) {
  const input = body(document, OPERATIONS);
  requireCondition(isDeepStrictEqual(input, body(document, OPERATIONS + '/{id}/execute')));
  schemaReference(requiredField(document, input, 'expected_node_id'), 'Id');
  const actions = dereference(document, requiredField(document, input, 'change'));
  equalSet(actions.oneOf.flatMap(variant => variant.properties.action.enum), USER_ACTIONS);
  if (automation) return;

  for (const [route, operation] of Object.entries(document.paths)) {
    if (!route.startsWith('/api/v1/targets/{id}/proxy/') || !operation.post) continue;
    const local = route.replace('/targets/{id}', '');
    const wrapper = body(document, route);
    schemaReference(requiredField(document, wrapper, 'expected_target_revision'), 'Revision');
    requireCondition(isDeepStrictEqual(requiredField(document, wrapper, 'request'), body(document, local)));
    requireCondition(Object.hasOwn(operation.post.responses, '502'));
  }
  for (const route of [DIRECT, '/api/v1/proxy/runtime/drain']) {
    const request = body(document, route);
    schemaReference(requiredField(document, request, 'expected_node_id'), 'Id');
    for (const key of ['expected_epoch', 'expected_revision'])
      schemaReference(requiredField(document, request, key), 'Revision');
  }
  const secret = dereference(document, document.components.schemas.ProxyPassword.properties.secret);
  requireCondition(secret.readOnly === true && secret['x-vproxy-sensitive'] === true);
}

// Follow the graph so an indirect reference to a secret is checked just as an
// inline field would be. Unreferenced cycles are not reachable from a root.
function reachable(document, roots) {
  const found = new Map();
  const pending = [roots];
  while (pending.length) {
    walk(pending.pop(), ({ $ref }) => {
      if ($ref === undefined || found.has($ref)) return;
      const component = localReference(document, $ref);
      found.set($ref, component);
      pending.push(component);
    });
  }
  return found;
}

function checkDisclosure(document, automation) {
  const all = reachable(document, document.paths);
  for (const group of ['schemas', 'parameters', 'responses']) {
    for (const name of Object.keys(document.components[group]))
      requireCondition(all.has('#/components/' + group + '/' + name));
  }
  const roots = automation ? document.paths : Object.entries(document.paths)
    .filter(([path, item]) => item.get && path !== '/api/v1/auth/session')
    .map(([, item]) => item.get.responses);
  const readable = automation ? all : reachable(document, roots);
  const forbidden = /^(?:password|current_password|new_password|password_hash|secret|token|access_token|credential|credentials|csrf_token|administrator|authorization|verifier|digest|private_key|pem|bearer|payload)$/u;
  for (const model of [roots, ...readable.values()]) {
    walk(model, value => {
      requireCondition(value['x-vproxy-sensitive'] !== true && value.writeOnly !== true);
      if (object(value.properties))
        requireCondition(!Object.keys(value.properties).some(name => forbidden.test(name)));
    });
  }
}

export function structure(document, audience) {
  requireCondition(audience === 'browser' || audience === 'automation');
  const automation = audience === 'automation';
  requireCondition(document.openapi === '3.1.2' && document.jsonSchemaDialect === DIALECT);
  requireCondition(object(document.info) && typeof document.info.title === 'string' && document.info.title.length !== 0);
  requireCondition(typeof document.info.version === 'string' && document.info.version.length !== 0);
  requireCondition(object(document.paths) && object(document.components?.schemas));
  requireCondition(Array.isArray(document.servers) && document.servers.length !== 0);
  requireCondition(document.servers.every(server => object(server) && typeof server.url === 'string' && server.url.startsWith('https://')));
  requireCondition(!Object.hasOwn(document, 'security'));
  checkSchemes(document, automation);
  const ids = new Set();
  const inline = [];
  walk(document, value => {
    if (Object.hasOwn(value, '$ref')) localReference(document, value.$ref);
    if (Object.hasOwn(value, 'schema')) inline.push(value.schema);
  });
  checkDisclosure(document, automation);
  if (automation) equalSet(Object.keys(document.paths), Object.keys(AUTOMATION_PATHS));
  for (const route of Object.keys(AUTOMATION_PATHS)) requireCondition(Object.hasOwn(document.paths, route));
  for (const [route, item] of Object.entries(document.paths)) {
    requireCondition(route.startsWith('/api/v1/') && object(item));
    requireCondition(Object.keys(item).every(key => METHODS.has(key) || PATH_FIELDS.has(key) || key.startsWith('x-')));
    const slots = [...route.matchAll(/\{([^{}]+)\}/gu)].map(match => match[1]);
    requireCondition(new Set(slots).size === slots.length);
    requireCondition(route.replaceAll(/\{[^{}]+\}/gu, '').search(/[{}]/u) === -1);
    const inherited = parameters(document, item.parameters ?? []);
    const methods = Object.keys(item).filter(key => METHODS.has(key));
    requireCondition(methods.length !== 0 && methods.includes('get') === methods.includes('head'));
    const definition = AUTOMATION_PATHS[route];
    if (definition) {
      const expected = Object.keys(definition).filter(key => METHODS.has(key));
      equalSet(methods.filter(key => key !== 'head'), expected);
    }
    for (const method of methods) {
      const operation = item[method];
      requireCondition(object(operation) && typeof operation.operationId === 'string' && operation.operationId.length !== 0);
      requireCondition(!ids.has(operation.operationId));
      ids.add(operation.operationId);
      const combined = new Map([...inherited, ...parameters(document, operation.parameters ?? [])]);
      equalSet([...combined.values()].filter(p => p.in === 'path').map(p => p.name), slots);
      checkAccess(operation, route, method, combined, automation);
      requireCondition(object(operation.responses) && Object.hasOwn(operation.responses, 'default'));
      for (const [status, value] of Object.entries(operation.responses)) {
        requireCondition(/^(?:[1-5](?:[0-9]{2}|XX)|default)$/u.test(status));
        const response = dereference(document, value);
        requireCondition(typeof response.description === 'string');
        if (method === 'head' || status === '204') requireCondition(!Object.hasOwn(response, 'content'));
        else jsonContent(response, status.startsWith('2') ? undefined : 'ApiError');
      }
    }
    headMatches(document, item);
  }
  checkCommands(document, automation);
  return { paths: Object.keys(document.paths).length, operations: ids.size, inline };
}

// Shared operations differ only in who can call them. Keep their wire models
// and parameters aligned even when each document compiles on its own.
export function sharedContract(browser, automation) {
  for (const [group, entries] of Object.entries(automation.components)) {
    for (const [name, entry] of Object.entries(entries))
      requireCondition(isDeepStrictEqual(entry, browser.components[group]?.[name]));
  }
  for (const [route, item] of Object.entries(automation.paths)) {
    const full = browser.paths[route];
    requireCondition(isDeepStrictEqual(item.parameters, full.parameters));
    for (const method of Object.keys(item).filter(key => METHODS.has(key))) {
      for (const key of ['operationId', 'parameters', 'requestBody', 'responses'])
        requireCondition(isDeepStrictEqual(item[method][key], full[method][key]));
    }
  }
}

function schemaValidators(document, inline, audience, dependencies) {
  const ajv = new dependencies.Ajv2020({
    allErrors: true, strict: false, logger: false, validateFormats: true,
    coerceTypes: false, useDefaults: false, removeAdditional: false,
  });
  dependencies.addFormats(ajv);
  const schemas = document.components.schemas;
  for (const schema of [...Object.values(schemas), ...inline]) {
    requireCondition(typeof schema === 'boolean' || object(schema));
    // Current exports have one local components namespace. Do not introduce a
    // second schema resource/dynamic resolver while claiming local-only checks.
    walk(schema, value => {
      requireCondition(!Object.hasOwn(value, '$id') && !Object.hasOwn(value, '$dynamicRef'));
      if (Object.hasOwn(value, '$schema')) requireCondition(value.$schema === DIALECT);
      if (Object.hasOwn(value, '$ref')) requireCondition(typeof value.$ref === 'string' && value.$ref.startsWith('#/components/schemas/'));
    });
    requireCondition(ajv.validateSchema(schema));
  }
  // This is a resolution registry, NOT an OpenAPI document meta-validation.
  // Compiling a fragment below applies that actual Schema Object and preserves
  // its existing #/components/schemas references without modifying the inputs.
  const registry = `urn:vproxy:management-contract:${audience}`;
  const definitions = Object.fromEntries(inline.map((schema, index) => [`inline${index}`, schema]));
  ajv.addSchema({ $id: registry, $schema: DIALECT, components: { schemas }, $defs: definitions });
  const validators = new Map();
  for (const name of Object.keys(schemas)) {
    const escaped = name.replaceAll('~', '~0').replaceAll('/', '~1');
    validators.set(name, ajv.compile({ $ref: `${registry}#/components/schemas/${escaped}` }));
  }
  for (let index = 0; index < inline.length; index++) ajv.compile({ $ref: `${registry}#/$defs/inline${index}` });
  return validators;
}

function syntheticCases([browser, automation], [sessionDoc, automationDoc]) {
  const counts = { accepted: 0, rejected: 0 };
  const request = (validators, document, route) => {
    const validate = validators.get(body(document, route).$ref.split('/').at(-1));
    return (value, expected) => {
      requireCondition(validate(value) === expected);
      counts[expected ? 'accepted' : 'rejected']++;
    };
  };
  const user = request(automation, automationDoc, OPERATIONS);
  const local = request(browser, sessionDoc, DIRECT);
  const remote = request(browser, sessionDoc, TARGET);
  const expected = { expected_node_id: ID, expected_epoch: '1', expected_revision: '9007199254740993' };
  const action = { action: 'set_user_active', id: OTHER_ID, active: false };
  const operation = { ...expected, change: action };
  const direct = { ...expected, change: { kind: 'user', data: action } };
  const target = { expected_target_revision: '3', request: direct };
  user(operation, true);
  user({ ...operation, expected_node_id: null }, false);
  user({ ...operation, expected_revision: 9007199254740992 }, false);
  user(direct, false);
  user({ ...operation, change: { ...action, secret: 'unexpected' } }, false);
  local(direct, true);
  local(operation, false);
  remote(target, true);
  remote({ request: direct }, false);
  local(target, false);
  return counts;
}

function main() {
  const parsed = parseArgs({ options: { 'web-root': { type: 'string' } }, allowPositionals: true });
  requireCondition(parsed.positionals.length === 2);
  const webRoot = path.resolve(parsed.values['web-root'] ?? fileURLToPath(new URL('../web/', import.meta.url)));
  phase = 'dependencies';
  const webRequire = createRequire(path.join(webRoot, 'package.json'));
  const formatsPackage = webRequire.resolve('ajv-formats/package.json');
  // Resolve Ajv from ajv-formats' own dependency graph, not a hoisted Ajv 6.
  const formatsRequire = createRequire(formatsPackage);
  const module = formatsRequire('ajv/dist/2020.js');
  const formats = webRequire('ajv-formats');
  const dependencies = { Ajv2020: module.default ?? module, addFormats: formats.default ?? formats };
  const version = formatsRequire('ajv/package.json').version;
  requireCondition(typeof version === 'string' && version.startsWith('8.'));
  phase = 'bounded-input';
  const documents = parsed.positionals.map(readDocument);
  const validators = [];
  const results = {};
  for (let index = 0; index < documents.length; index++) {
    const audience = index === 0 ? 'browser' : 'automation';
    phase = `${audience}-structure`;
    const checked = structure(documents[index], audience);
    phase = `${audience}-schema`;
    validators.push(schemaValidators(documents[index], checked.inline, audience, dependencies));
    results[audience] = { paths: checked.paths, operations: checked.operations, schemas: validators[index].size, inline_schemas: checked.inline.length };
  }
  phase = 'shared-contract';
  sharedContract(...documents);
  phase = 'synthetic-cases';
  const cases = syntheticCases(validators, documents);
  process.stdout.write(`${JSON.stringify({
    status: 'passed', ajv: version, documents: results, cases,
    scope: 'Draft 2020-12 schema validation and compilation, shared wire contracts and authorization boundaries',
  })}\n`);
}

try {
  // ESM resolves its own URL through symlinks. Canonicalize the entry as well:
  // spelling/case/junction aliases must not silently turn a CLI run into an
  // import that exits successfully without checking either document.
  if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
    main();
  }
} catch {
  // Never print Ajv errors, submitted instances, file contents or paths.
  process.stderr.write(`${JSON.stringify({ status: 'failed', phase })}\n`);
  process.exitCode = 1;
}
