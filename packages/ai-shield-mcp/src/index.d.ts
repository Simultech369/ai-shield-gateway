import type { Readable, Writable } from "node:stream";

export declare const MCP_SERVER_NAME = "ai-shield-gateway";
export declare const MCP_SERVER_VERSION = "1.5.0";
export declare const SUPPORTED_PROTOCOL_VERSIONS: readonly ["2025-03-26", "2024-11-05"];
export declare const MAX_FRAME_BYTES = 1048576;
export declare const MAX_TOOL_TEXT_CHARS = 200000;
export declare const MAX_CITATIONS_COUNT = 100;
export declare const MAX_REMOTE_RESPONSE_BYTES = 2097152;
export declare const DEFAULT_EXPECTED_PAYEE = "0x487f865212902e176ba60ec0573b87859e59b271";

export type AiShieldToolName =
  | "shield_mask_pii"
  | "shield_unmask_pii"
  | "shield_scan_solidity"
  | "shield_verify_deposit"
  | "shield_verify_treasury_flow"
  | "shield_verify_citations"
  | "shield_council_review"
  | "shield_extract_url"
  | "shield_verify_receipt";

export interface McpToolAnnotations {
  readonly readOnlyHint: boolean;
  readonly destructiveHint: boolean;
  readonly idempotentHint: boolean;
  readonly openWorldHint: boolean;
}

export interface McpToolDefinition {
  readonly name: AiShieldToolName;
  readonly title: string;
  readonly description: string;
  readonly annotations: McpToolAnnotations;
  readonly inputSchema: {
    readonly type: "object";
    readonly required?: readonly string[];
    readonly properties: Readonly<Record<string, unknown>>;
  };
}

export declare const MCP_TOOLS: readonly McpToolDefinition[];

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcSuccessResponse<T = unknown> {
  jsonrpc: "2.0";
  id: string | number;
  result: T;
}

export interface JsonRpcErrorResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  error: JsonRpcErrorObject;
}

export type JsonRpcResponse<T = unknown> = JsonRpcSuccessResponse<T> | JsonRpcErrorResponse;

export interface McpToolCallResult {
  content: Array<{ type: "text"; text: string }>;
  isError: boolean;
}

export interface AiShieldMcpServerOptions {
  sessionSecret?: string;
  remoteBaseUrl?: string;
  remoteApiKey?: string;
  remoteRapidApiSecret?: string;
  expectedPayee?: string;
  fetchImpl?: typeof fetch;
}

export interface AiShieldMcpServer {
  readonly mode: "local" | "remote";
  readonly remoteBaseUrl: string | null;
  handleMessage(msg: unknown): Promise<JsonRpcResponse | null>;
}

export interface StdioTransportOptions {
  input?: Readable;
  output?: Writable;
}

export interface StdioTransportHandle {
  flush(): Promise<void>;
  detach(): void;
}

export declare function formatCliHelp(binName?: string): string;
export declare function handleCliFlags(
  argv?: string[],
  streams?: { stdout?: Pick<Writable, "write">; stderr?: Pick<Writable, "write">; stdinText?: string }
): 0 | 1 | null;
export declare function validateRemoteBaseUrl(rawUrl: string | null | undefined): string | null;
export declare function validateToolArguments(name: string, args: Record<string, unknown>): string | null;
export declare function createAiShieldMcpServer(options?: AiShieldMcpServerOptions): AiShieldMcpServer;
export declare function attachStdioTransport(
  server: AiShieldMcpServer,
  options?: StdioTransportOptions
): StdioTransportHandle;
