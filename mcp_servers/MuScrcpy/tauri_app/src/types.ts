export interface FleetDevice {
  id: string;
  platform: "ios" | "android";
  alias: string;
  name: string;
  model: string;
  os_version: string;
  transport: "usb" | "wifi";
  online: boolean;
  usb_connected: boolean;
  usb_watch_only: boolean;
  udid: string;
  serial: string;
  wifi_ip: string;
  wifi_port: number;
  agent_url: string;
  agent_version: string;
  jb_scheme: string;
  has_token: boolean;
  mirroring: boolean;
  recording: boolean;
  screen_width: number;
  screen_height: number;
}

export interface MirrorOptions {
  width?: number;
  bitrate?: number;
  fps?: number;
  max_height?: number;
  always_on_top?: boolean;
  invert_scroll?: boolean;
  usb_watch?: boolean;
  group_sync?: boolean;
  master_id?: string;
}

export interface ProxyStatus {
  running: boolean;
  engine: string;
  https_decrypt: boolean;
  system_proxy?: boolean;
  weak_net_active?: boolean;
  port: number;
  control_port: number;
  lan_ip: string;
  proxy_addr: string;
  capture_dir: string;
  ca_info: {
    ca_cert?: string;
    fingerprint?: string;
    portal_url?: string;
    ios_profile_url?: string;
    android_cert_url?: string;
  };
  flow_count: number;
  rewrite_count: number;
  breakpoint_count?: number;
  block_count?: number;
  host_count?: number;
  pending_breakpoints?: number;
  auto_purge_on_exit: boolean;
}

export interface PendingBreakpointItem {
  id: string;
  rule_name: string;
  phase: "request" | "response";
  method: string;
  url: string;
  host: string;
  full_path: string;
  status_code?: number;
  headers: Record<string, string>;
  body: string;
  created_at: number;
}

export interface TrafficFlow {
  flow_id: string;
  id?: string;
  captured_at?: string;
  epoch?: number;
  scheme?: string;
  url: string;
  method: string;
  host: string;
  path?: string;
  full_path?: string;
  status_code?: number;
  status_reason?: string;
  content_type?: string;
  duration_ms?: number;
  request_size?: number;
  response_size?: number;
  request_headers?: Record<string, string>;
  response_headers?: Record<string, string>;
  raw_http_path?: string;
  raw_resp_path?: string;
  ws_frames_path?: string;
  replayed?: boolean;
  rewritten?: boolean;
  blocked?: boolean;
  breakpoint_hit?: boolean;
  via_socks5?: boolean;
  h3_downgraded?: boolean;
  weak_net_ms?: number;
  mapped_remote?: string;
  host_mapped?: string;
  note?: string;
}

export interface WsFrameRecord {
  seq?: number;
  ts?: string;
  direction?: string; // "client->server" | "server->client" | "tx" | "rx"
  opcode?: number;
  length?: number;
  preview?: string;
  decoded_body?: string;
}

export interface FlowDetail {
  ok: boolean;
  flow: TrafficFlow;
  request_line: string;
  request_headers: Record<string, string>;
  request_body: string;
  request_body_raw: string;
  response_line: string;
  response_headers: Record<string, string>;
  response_body: string;
  ws_frames: WsFrameRecord[];
  curl: string;
}

export interface CliModelOption {
  id: string;
  label: string;
}

export interface OfficialCliInfo {
  id: string;
  name: string;
  installed: boolean;
  binary_path: string;
  version: string;
  configured_model: string;
  configured_effort: string;
  models: CliModelOption[];
  supports_effort: boolean;
  supports_mcp_flag: boolean;
  install_hint: string;
}

export interface AiToolStep {
  id: string;
  name: string;
  input?: unknown;
  resultPreview?: string;
  isError?: boolean;
  done: boolean;
}

export type AiTimelineBlock =
  | { kind: "thinking"; id: string; text: string }
  | { kind: "tool"; id: string; tool: AiToolStep }
  | { kind: "text"; id: string; text: string };

export interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  blocks?: AiTimelineBlock[];
  liveStatus?: string;
  thinkingTokens?: number;
  mcpConnected?: string[];
  cli?: string;
  model?: string;
  effort?: string;
  attachedPacketTitle?: string;
  startedAt?: number;
  durationMs?: number;
  isError?: boolean;
  streaming?: boolean;
}

export interface AttachedPacketContext {
  flowId: string;
  title: string;
  summaryPrompt: string;
}

export interface AiProviderProfileInput {
  id: string;
  engine: string; // "claude" | "codex" | "muagent" | "gemini"
  name: string;
  kind: string; // "native" | "official" | "custom"
  base_url: string;
  api_key: string;
  default_model: string;
  opus_model?: string;
  sonnet_model?: string;
  haiku_model?: string;
  models: string[];
  protocol: string; // "anthropic" | "openai_chat" | "openai_responses"
  notes?: string;
}

export interface AiProviderCardView {
  id: string;
  engine: string;
  name: string;
  kind: string;
  base_url: string;
  api_key_masked?: string;
  has_api_key?: boolean;
  default_model: string;
  opus_model?: string;
  sonnet_model?: string;
  haiku_model?: string;
  models: string[];
  protocol?: string;
  notes?: string;
}

export interface CustomMcpEntry {
  id: string;
  name: string;
  enabled: boolean;
  transport: "http" | "stdio";
  url: string;
  command: string;
  args: string[];
}

export interface AiHubOverview {
  ok: boolean;
  active_engine: string;
  active_providers: Record<string, string>;
  native: {
    claude: any;
    codex: any;
    gemini: any;
  };
  providers: AiProviderCardView[];
  mcps: any[];
  skills: Array<{ id: string; path: string; description: string }>;
  custom_system_prompt: string;
  auto_approve_tools: boolean;
  presets: any[];
}

export interface ConversationSummary {
  id: string;
  title: string;
  pinned: boolean;
  created_at: number;
  updated_at: number;
  cli: string;
  provider_id: string;
  model: string;
  effort: string;
  cli_session_id: string;
  message_count: number;
  preview: string;
  source: string;
}

export interface ConversationRecord {
  id: string;
  title: string;
  pinned: boolean;
  created_at: number;
  updated_at: number;
  cli: string;
  provider_id: string;
  model: string;
  effort: string;
  cli_session_id: string;
  target_device: string;
  source: string;
  messages: ChatMessage[];
}
