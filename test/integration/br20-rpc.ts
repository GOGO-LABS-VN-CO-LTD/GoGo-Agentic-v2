import assert from 'node:assert/strict';
import { connect as tlsConnect } from 'node:tls';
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

// The loopback Temporal fixture publishes 7233 on 127.0.0.1 only (temporal-topology PortBindings). A probe
// that dials `localhost` lets gRPC try ::1 as well and report that address's ECONNREFUSED as the last error
// instead of the TLS refusal (CI run 45574339918). Every BR-20 probe dials the IPv4 listener explicitly; the
// certificate name stays a separate `serverName`, so a wrong-SAN case never changes the host it reaches.
export function ipv4Loopback(address: string) {
  const separator = address.lastIndexOf(':');
  const host = address.slice(0, separator);
  const port = Number(address.slice(separator + 1));
  assert.ok((host === 'localhost' || host === '127.0.0.1') && Number.isInteger(port) && port > 0 && port < 65_536,
    'BR-20 probes need the loopback listener, got ' + address);
  return '127.0.0.1:' + String(port);
}

// A refusal that never reached the listener is not TLS evidence.
export const transportFailure = /ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|ENOTFOUND|EADDRNOTAVAIL|::1/;

type PeerOptions = { root: Buffer; pair?: { crt: Buffer; key: Buffer }; serverName: string };

// gRPC can collapse a peer alert into UNAVAILABLE. Observe a fresh TLS 1.3 connection with the
// same credentials. Local secureConnect alone precedes the server's client-certificate check, so the
// client sends the HTTP/2 preface and waits for the server's answer: an alert (resolve its code), server
// bytes (the peer accepted the client), a close without an alert, or the timeout. Every path settles.
//
// A raw TLS socket, not http2.connect: once the http2 session has connected, a later TLS alert destroys
// it without emitting 'error' or 'close', and destroy() is then a no-op, so the promise never settled and
// the event loop drained (CI run 45443658224, PR #131).
const h2Preface = Buffer.concat([Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'), Buffer.from([0, 0, 0, 4, 0, 0, 0, 0, 0])]);
export function peerTlsError(address: string, options: PeerOptions & { timeoutMs?: number }) {
  const separator = address.lastIndexOf(':');
  return new Promise<string>((resolve, reject) => {
    let settled = false;
    const finish = (settle: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      settle();
    };
    const socket = tlsConnect({
      host: address.slice(0, separator), port: Number(address.slice(separator + 1)), servername: options.serverName,
      ca: options.root, minVersion: 'TLSv1.3', rejectUnauthorized: true, ALPNProtocols: ['h2'],
      ...(options.pair && { cert: options.pair.crt, key: options.pair.key }),
    });
    const timer = setTimeout(() => finish(() => reject(new Error('TLS peer alert timed out'))), options.timeoutMs ?? 15_000);
    socket.once('secureConnect', () => socket.write(h2Preface));
    socket.on('data', () => finish(() => reject(new Error('TLS peer accepted the client'))));
    socket.once('error', (error: NodeJS.ErrnoException) =>
      finish(() => error.code ? resolve(error.code) : reject(error)));
    socket.once('close', () => finish(() => reject(new Error('TLS connection closed without a certificate alert'))));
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
    // The gRPC deadline ends the call; the ref'd ceiling also settles if no status ever arrives.
    const ceiling = setTimeout(() => done({ code: status.DEADLINE_EXCEEDED, details: 'BR-20 handshake ceiling' }), 20_000);
    function done(result: { code: number; details: string }) {
      clearTimeout(ceiling);
      client.close();
      resolve(result);
    }
    client.makeUnaryRequest(rpc.descriptor.path, rpc.encode, rpc.decode, {}, new Metadata(),
      { deadline: Date.now() + 15_000 }, () => undefined)
      .on('status', result => done({ code: result.code, details: result.details }));
  });
}
