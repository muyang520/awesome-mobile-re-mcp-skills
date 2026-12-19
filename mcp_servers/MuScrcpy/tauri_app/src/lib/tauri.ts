import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  FleetDevice,
  FlowDetail,
  MirrorOptions,
  PendingBreakpointItem,
  ProxyStatus,
  TrafficFlow,
} from "../types";

export const api = {
  getBootstrap: () => invoke<any>("get_bootstrap_state"),
  checkEnv: () => invoke<any>("check_env"),
  openExternal: (target: string) => invoke<any>("open_external_target", { target }),
  pickPackageFile: () => invoke<{ ok: boolean; path?: string }>("pick_package_file"),
  codecTransform: (op: string, input: string, secret?: string) =>
    invoke<{ ok: boolean; output: string }>("reverse_codec_transform", { op, input, secret }),

  // Fleet
  discoverDevices: () => invoke<FleetDevice[]>("discover_devices"),
  setDeviceAlias: (deviceId: string, alias: string) =>
    invoke<any>("set_device_alias", { deviceId, alias }),
  addIosWifi: (ip: string, token: string, alias: string) =>
    invoke<any>("add_ios_wifi", { ip, token, alias }),
  pairIosUsbToWifi: (deviceId?: string) =>
    invoke<any>("pair_ios_usb_to_wifi", { deviceId }),
  addAndroidWifi: (addr: string, alias: string) =>
    invoke<any>("add_android_wifi", { addr, alias }),
  removeDevice: (deviceId: string) => invoke<any>("remove_device", { deviceId }),
  startMirror: (deviceId: string, options?: MirrorOptions) =>
    invoke<any>("start_mirror", { deviceId, options }),
  tileMirrors: (deviceIds: string[], options?: MirrorOptions) =>
    invoke<any>("tile_mirrors", { deviceIds, options }),
  stopMirror: (deviceId: string) => invoke<any>("stop_mirror", { deviceId }),
  stopAllMirrors: () => invoke<any>("stop_all_mirrors"),
  deviceAct: (deviceId: string, action: string, params: Record<string, any> = {}) =>
    invoke<any>("device_act", { deviceId, action, params }),
  screenObserve: (deviceId?: string, includeB64 = false) =>
    invoke<any>("screen_observe", { deviceId, includeB64 }),
  installPackage: (deviceIds: string[], pkgPath: string) =>
    invoke<any>("install_package", { deviceIds, pkgPath }),
  startRecording: (deviceId: string) => invoke<any>("start_recording", { deviceId }),
  stopRecording: (deviceId: string) => invoke<any>("stop_recording", { deviceId }),
  fridaDumpIpa: (deviceId?: string, bundleId?: string, fridaHost?: string) =>
    invoke<any>("frida_dump_ipa", { deviceId, bundleId, fridaHost }),

  // MuProxy & Cache
  proxyStatus: () => invoke<ProxyStatus>("proxy_status"),
  proxyStart: (port?: number) => invoke<ProxyStatus>("proxy_start", { port }),
  proxyStop: () => invoke<ProxyStatus>("proxy_stop"),
  proxyUpdateFilter: (updates: Record<string, any>) =>
    invoke<any>("proxy_update_filter", { updates }),
  trafficList: (limit = 500, hostFilter?: string, pathFilter?: string) =>
    invoke<TrafficFlow[]>("traffic_list", { limit, hostFilter, pathFilter }),
  trafficDetail: (flowId: string) => invoke<FlowDetail>("traffic_detail", { flowId }),
  trafficDiff: (flowIdA: string, flowIdB: string) =>
    invoke<any>("traffic_diff", { flowIdA, flowIdB }),
  trafficReplay: (method: string, url: string, headers: Record<string, string>, body: string) =>
    invoke<any>("traffic_replay", { method, url, headers, body }),
  trafficDelete: (flowIds: string[]) => invoke<any>("traffic_delete", { flowIds }),
  trafficClear: (purgeHistory = true) => invoke<any>("traffic_clear", { purgeHistory }),
  getRewriteRules: () => invoke<any[]>("get_rewrite_rules"),
  setRewriteRules: (rules: any[]) => invoke<any>("set_rewrite_rules", { rules }),
  proxyGetFullConfig: () => invoke<any>("proxy_get_full_config"),
  proxySaveFullConfig: (updates: Record<string, any>) =>
    invoke<any>("proxy_save_full_config", { updates }),
  proxyListPendingBreakpoints: () =>
    invoke<PendingBreakpointItem[]>("proxy_list_pending_breakpoints"),
  proxyResolveBreakpoint: (decision: Record<string, any>) =>
    invoke<any>("proxy_resolve_breakpoint", { decision }),
  proxySetSystemProxy: (enable: boolean) =>
    invoke<any>("proxy_set_system_proxy", { enable }),
  proxyTrustLocalCa: () => invoke<any>("proxy_trust_local_ca"),
  trafficExportHar: () => invoke<any>("traffic_export_har"),
  androidSetProxy: (deviceId: string | undefined, enable: boolean) =>
    invoke<any>("android_set_proxy", { deviceId, enable }),
  androidInstallCa: (deviceId?: string) => invoke<any>("android_install_ca", { deviceId }),
  androidClearAppCache: (
    deviceId?: string,
    packageName?: string,
    fullReset = false,
    relaunch = true
  ) =>
    invoke<any>("android_clear_app_cache", {
      deviceId,
      packageName,
      fullReset,
      relaunch,
    }),
  inspectCache: () => invoke<any>("inspect_cache"),
  cleanCache: (target: "all" | "captures" | "sessions") =>
    invoke<any>("clean_cache", { target }),
  setAutoPurge: (enabled: boolean) => invoke<any>("set_auto_purge", { enabled }),

  // Official CLI & Native AI Workbench
  aiStatus: () => invoke<any>("ai_status"),
  aiRefreshClis: () => invoke<any>("ai_refresh_clis"),
  aiSendTurn: (request: {
    cli: string;
    prompt: string;
    model: string;
    effort: string;
    target_device: string;
    context_packet?: string;
    image_path?: string;
    resume_session_id?: string;
    history_messages?: any[];
  }) => invoke<any>("ai_send_turn", { request }),
  aiStopTurn: () => invoke<any>("ai_stop_turn"),
  aiResetSession: () => invoke<any>("ai_reset_session"),
  aiBindSession: (cli: string, sessionId: string) =>
    invoke<any>("ai_bind_session", { cli, sessionId }),

  // Built-in AI Provider Hub (MuSwitch)
  aiHubOverview: () => invoke<any>("ai_hub_overview"),
  aiHubUpsertProvider: (profile: any, activate: boolean) =>
    invoke<any>("ai_hub_upsert_provider", { profile, activate }),
  aiHubDeleteProvider: (providerId: string) =>
    invoke<any>("ai_hub_delete_provider", { providerId }),
  aiHubActivateProvider: (engine: string, providerId: string) =>
    invoke<any>("ai_hub_activate_provider", { engine, providerId }),
  aiHubTestProvider: (
    providerId: string | undefined,
    baseUrl: string,
    apiKey: string
  ) => invoke<any>("ai_hub_test_provider", { providerId, baseUrl, apiKey }),
  aiHubSyncToNative: (providerId: string) =>
    invoke<any>("ai_hub_sync_to_native", { providerId }),
  aiHubSavePreferences: (
    customSystemPrompt: string,
    autoApproveTools: boolean,
    customMcps?: any[]
  ) =>
    invoke<any>("ai_hub_save_preferences", {
      customSystemPrompt,
      autoApproveTools,
      customMcps,
    }),

  // Persistent Conversation History
  aiConversationsList: (includeAllNative = false) =>
    invoke<any[]>("ai_conversations_list", { includeAllNative }),
  aiConversationLoad: (conversationId: string) =>
    invoke<any>("ai_conversation_load", { conversationId }),
  aiConversationSave: (record: any) =>
    invoke<any>("ai_conversation_save", { record }),
  aiConversationRename: (
    conversationId: string,
    title?: string,
    pinned?: boolean
  ) => invoke<any>("ai_conversation_rename", { conversationId, title, pinned }),
  aiConversationDelete: (conversationId: string) =>
    invoke<any>("ai_conversation_delete", { conversationId }),
  aiConversationsClear: (includeAllNative = false) =>
    invoke<any>("ai_conversations_clear", { includeAllNative }),
  aiExportMarkdown: (title: string, markdown: string) =>
    invoke<{ ok: boolean; path: string }>("ai_export_markdown", {
      title,
      markdown,
    }),

  // SQLite Persistent App Settings
  appGetSettings: () => invoke<Record<string, any>>("app_get_settings"),
  appSaveSettings: (updates: Record<string, any>) =>
    invoke<any>("app_save_settings", { updates }),
  appDbStats: () => invoke<any>("app_db_stats"),
};

export const events = {
  onTrafficFlows: (cb: (flows: TrafficFlow[]) => void) =>
    listen<{ flows: TrafficFlow[] }>("traffic://flows", (ev) => {
      if (ev.payload?.flows) cb(ev.payload.flows);
    }),
  onTrafficBreakpoints: (cb: (pending: PendingBreakpointItem[]) => void) =>
    listen<{ pending: PendingBreakpointItem[] }>("traffic://breakpoints", (ev) => {
      cb(ev.payload?.pending || []);
    }),
  onAiEvent: (cb: (payload: any) => void) =>
    listen<any>("ai://event", (ev) => cb(ev.payload)),
  onAiInjectUserTurn: (cb: (payload: any) => void) =>
    listen<any>("ai://inject_user_turn", (ev) => cb(ev.payload)),
};
