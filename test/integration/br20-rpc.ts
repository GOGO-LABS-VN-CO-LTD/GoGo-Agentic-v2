import assert from 'node:assert/strict';
import { connect } from 'node:http2';
import { Client, credentials, Metadata, status } from '@grpc/grpc-js';
import type { TLSConfig } from '@temporalio/client';
import proto from '@temporalio/proto';
import { Reader, Writer } from 'protobufjs';
import type { Service } from 'protobufjs';

const workflow = proto.temporal.api.workflowservice.v1.WorkflowService as unknown as Service;
const operator = proto.temporal.api.operatorservice.v1.OperatorService as unknown as Service;

function describe(service: Service, name: string) {
  const method = service.methods[name];
  assert.ok(method, `Missing protobuf descriptor for ${service.fullName}/${name}`);
  method.resolve();
  const { resolvedRequestType: request, resolvedResponseType: response } = method;
  assert.ok(request && response);
  return {
    descriptor: {
      path: `/${service.fullName.slice(1)}/${method.name}`,
      requestType: request.fullName.slice(1),
      responseType: response.fullName.slice(1),
      requestStream: Boolean(method.requestStream),
      responseStream: Boolean(method.responseStream),
      source: '@temporalio/proto@1.25.0',
    },
    encode: (input: object) => Buffer.from(request.encode(input).finish()),
    decode: (bytes: Buffer): object => response.decode(bytes),
  };
}

export const workflowRPC = (name: string) => describe(workflow, name);
// Trace recording must not throw from a gRPC callback on a method outside the pinned service.
export const workflowDescriptor = (name: string) =>
  Object.hasOwn(workflow.methods, name) ? workflowRPC(name).descriptor : undefined;
const operatorRPC = (name: string) => describe(operator, name);

// AdminService is absent from the TS SDK. Wire schema is from server v1.32.2,
// proto/internal/temporal/server/api/adminservice/v1/{service,request_response}.proto.
const adminPackage = 'temporal.server.api.adminservice.v1';
const execution = proto.temporal.api.common.v1.WorkflowExecution;
const adminDelete: ReturnType<typeof describe> = {
  descriptor: {
    path: `/${adminPackage}.AdminService/DeleteWorkflowExecution`,
    requestType: `${adminPackage}.DeleteWorkflowExecutionRequest`,
    responseType: `${adminPackage}.DeleteWorkflowExecutionResponse`,
    requestStream: false,
    responseStream: false,
    source: 'temporalio/temporal@v1.32.2',
  },
  encode(input) {
    assert.ok('namespace' in input && typeof input.namespace === 'string');
    assert.ok('execution' in input && input.execution && typeof input.execution === 'object');
    const writer = Writer.create().uint32(10).string(input.namespace).uint32(18).fork();
    return Buffer.from(execution.encode(input.execution, writer).ldelim().finish());
  },
  decode(bytes) {
    const reader = Reader.create(bytes);
    const warnings: string[] = [];
    while (reader.pos < reader.len) {
      const tag = reader.uint32();
      if (tag === 10) warnings.push(reader.string());
      else reader.skipType(tag & 7);
    }
    return { warnings };
  },
};

export const deniedRPCs = {
  'namespace-register': [workflowRPC('RegisterNamespace')],
  'namespace-update': [workflowRPC('UpdateNamespace')],
  'namespace-delete': [operatorRPC('DeleteNamespace')],
  'workflow-delete': [workflowRPC('DeleteWorkflowExecution')],
  'workflow-reset': [workflowRPC('ResetWorkflowExecution')],
  'history-delete': [adminDelete],
  'operator-search-attributes': [operatorRPC('AddSearchAttributes'), operatorRPC('RemoveSearchAttributes')],
  'start-undeclared-workflow': [workflowRPC('StartWorkflowExecution')],
} as const;

type Rpc = ReturnType<typeof describe>;
export type DeniedAction = keyof typeof deniedRPCs;

export function suiteRPCs(address: string, tls: TLSConfig) {
  assert.ok(tls.clientCertPair && tls.serverNameOverride && tls.serverRootCACertificate);
  const client = new Client(address, credentials.createSsl(Buffer.from(tls.serverRootCACertificate),
    Buffer.from(tls.clientCertPair.key), Buffer.from(tls.clientCertPair.crt)), {
    'grpc.ssl_target_name_override': tls.serverNameOverride,
    'grpc.enable_retries': 0,
  });
  return {
    // The exact leaf bytes this client presents; receipts derive the principal from it.
    leaf: Buffer.from(tls.clientCertPair.crt),
    close: () => client.close(),
    call: (rpc: Rpc, input: object) => new Promise<{ response: object; grpcStatus: number }>((resolve, reject) => {
      let response: object | undefined;
      client.makeUnaryRequest(rpc.descriptor.path, rpc.encode, rpc.decode, input, new Metadata(),
        { deadline: Date.now() + 40_000 }, (error, message) => {
          if (error) reject(error);
          response = message;
        }).on('status', result => {
        if (result.code !== status.OK || response === undefined) {
          reject(new Error(`${rpc.descriptor.path} gRPC status ${String(result.code)} or missing ACK`));
        } else {
          resolve({ response, grpcStatus: result.code });
        }
      });
    }),
  };
}

type PeerOptions = { root: Buffer; pair?: { crt: Buffer; key: Buffer }; serverName: string };

// gRPC can collapse a peer alert into UNAVAILABLE. Observe a fresh TLS 1.3 connection with the
// same credentials. Local secureConnect alone precedes the server's client-certificate check.
export function peerTlsError(address: string, options: PeerOptions) {
  return new Promise<string>((resolve, reject) => {
    const session = connect('https://' + address, {
      ca: options.root, servername: options.serverName, minVersion: 'TLSv1.3', rejectUnauthorized: true,
      ...(options.pair && { cert: options.pair.crt, key: options.pair.key }),
    });
    const timer = setTimeout(() => session.destroy(new Error('TLS peer alert timed out')), 15_000);
    session.once('error', (error: NodeJS.ErrnoException) => error.code ? resolve(error.code) : reject(error));
    session.once('remoteSettings', () => session.destroy(new Error('TLS peer accepted the client')));
    session.once('close', () => {
      clearTimeout(timer);
      reject(new Error('TLS connection closed without a certificate alert'));
    });
  });
}

// One GetSystemInfo over a fresh channel. Returns the final status instead of throwing, so identity
// probes can tell a TLS refusal (UNAVAILABLE) from an ACK. Retries and waitForReady stay off.
export function tlsHandshake(address: string, options: PeerOptions) {
  const rpc = workflowRPC('GetSystemInfo');
  const creds = options.pair ? credentials.createSsl(options.root, options.pair.key, options.pair.crt)
    : credentials.createSsl(options.root);
  const client = new Client(address, creds, {
    'grpc.ssl_target_name_override': options.serverName, 'grpc.enable_retries': 0,
  });
  return new Promise<{ code: number; details: string }>(resolve => {
    client.makeUnaryRequest(rpc.descriptor.path, rpc.encode, rpc.decode, {}, new Metadata(),
      { deadline: Date.now() + 15_000 }, () => undefined)
      .on('status', result => { client.close(); resolve({ code: result.code, details: result.details }); });
  });
}
