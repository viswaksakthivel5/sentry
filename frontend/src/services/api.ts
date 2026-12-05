import {
  AuditEvent,
  AuditVerifyResult,
  BackendSecurityEvent,
  ConversationMessage,
  HumanApproval,
  JsonObject,
  LabMetrics,
  LabRun,
  LabScenario,
  PersistentRestriction,
  ProviderStatus,
  RegisteredTool,
  SecurityActivityRecord,
  SIPEvidence,
  StreamStageMeta,
  StreamStartMeta,
  TaskContract,
  TaskCreateRequest,
  ToolTraceItem,
  TraceSpanItem,
  UploadedFileItem,
  WorkspaceChatResult,
  WorkspaceStreamEvent,
} from '../types';

const BASE_URL = '/api';

async function handleJson<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let errMsg = `HTTP ${res.status}`;
    try {
      const errBody: { detail?: string | { message?: string } } = await res.json();
      if (typeof errBody?.detail === 'object' && errBody.detail?.message) {
        errMsg = errBody.detail.message;
      } else if (typeof errBody?.detail === 'string') {
        errMsg = errBody.detail;
      }
    } catch {
      // ignore parse failure
    }
    throw new Error(errMsg);
  }
  return res.json() as Promise<T>;
}

export const api = {
  // Health & Provider
  async getHealth(): Promise<{ status: string; service: string; policy_engine: string }> {
    const res = await fetch('/health');
    return handleJson(res);
  },

  async getProviderStatus(provider?: string): Promise<ProviderStatus> {
    const qs = provider ? `?provider=${encodeURIComponent(provider)}` : '';
    const res = await fetch(`${BASE_URL}/workspace/provider${qs}`);
    return handleJson(res);
  },

  // AI Workspace Chat & Uploads
  async uploadFile(file: File, sessionId: string, taskId?: string): Promise<UploadedFileItem> {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('session_id', sessionId);
    if (taskId) fd.append('task_id', taskId);
    const res = await fetch(`${BASE_URL}/workspace/upload`, {
      method: 'POST',
      body: fd,
    });
    return handleJson(res);
  },

  async listUploads(sessionId?: string): Promise<UploadedFileItem[]> {
    const qs = sessionId ? `?session_id=${encodeURIComponent(sessionId)}` : '';
    const res = await fetch(`${BASE_URL}/workspace/uploads${qs}`);
    return handleJson(res);
  },

  async sendChatMessage(
    payload: {
      session_id: string;
      task_id: string;
      message: string;
      attachment_ids?: string[];
      provider?: string;
    },
    signal?: AbortSignal
  ): Promise<WorkspaceChatResult> {
    const res = await fetch(`${BASE_URL}/workspace/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
    return handleJson(res);
  },

  async streamWorkspaceChat(
    payload: {
      session_id: string;
      task_id: string;
      message: string;
      attachment_ids?: string[];
      provider?: string;
    },
    handlers: {
      onStart?: (meta: StreamStartMeta) => void;
      onStage?: (stage: StreamStageMeta) => void;
      onToken?: (delta: string) => void;
      onToolTrace?: (trace: ToolTraceItem) => void;
      onError?: (message: string) => void;
      onDone?: (result: WorkspaceChatResult) => void;
    },
    signal?: AbortSignal
  ): Promise<WorkspaceChatResult | null> {
    const res = await fetch(`${BASE_URL}/workspace/chat/stream`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
    if (!res.ok) {
      const txt = await res.text();
      let detail: unknown = txt;
      try {
        const parsed: { detail?: string | { message?: string } } = JSON.parse(txt);
        detail =
          typeof parsed.detail === 'object' && parsed.detail?.message
            ? parsed.detail.message
            : parsed.detail || txt;
      } catch {
        // non-JSON body
      }
      throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
    }
    const reader = res.body?.getReader();
    if (!reader) {
      return null;
    }
    const decoder = new TextDecoder();
    let buffer = '';
    let finalResult: WorkspaceChatResult | null = null;

    const processLine = (line: string) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      const evt = JSON.parse(trimmed) as WorkspaceStreamEvent;
      if (evt.type === 'start') handlers.onStart?.(evt);
      else if (evt.type === 'stage') handlers.onStage?.(evt);
      else if (evt.type === 'token' && typeof evt.delta === 'string') handlers.onToken?.(evt.delta);
      else if (evt.type === 'tool_trace' && evt.trace) handlers.onToolTrace?.(evt.trace);
      else if (evt.type === 'error') handlers.onError?.(evt.message || 'Streaming error');
      else if (evt.type === 'done' && evt.result) {
        finalResult = evt.result;
        handlers.onDone?.(evt.result);
      }
    };

    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let nlIdx = buffer.indexOf('\n');
        while (nlIdx !== -1) {
          const line = buffer.slice(0, nlIdx);
          buffer = buffer.slice(nlIdx + 1);
          processLine(line);
          nlIdx = buffer.indexOf('\n');
        }
      }
      if (buffer.trim()) {
        processLine(buffer);
      }
    } finally {
      reader.releaseLock();
    }
    return finalResult;
  },

  async getChatHistory(sessionId: string): Promise<ConversationMessage[]> {
    const res = await fetch(`${BASE_URL}/workspace/history?session_id=${encodeURIComponent(sessionId)}`);
    return handleJson(res);
  },

  // Task Contracts & APE Persistent Restrictions
  async getTasks(): Promise<TaskContract[]> {
    const res = await fetch(`${BASE_URL}/tasks`);
    return handleJson(res);
  },

  async createTask(data: TaskCreateRequest): Promise<TaskContract> {
    const res = await fetch(`${BASE_URL}/tasks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    return handleJson(res);
  },

  async revokeTask(
    taskId: string
  ): Promise<{ task_id: string; status: string; revoked_at: string }> {
    const res = await fetch(`${BASE_URL}/tasks/${encodeURIComponent(taskId)}/revoke`, { method: 'POST' });
    return handleJson(res);
  },

  async getTaskRestrictions(taskId: string): Promise<PersistentRestriction[]> {
    const res = await fetch(`${BASE_URL}/tasks/${encodeURIComponent(taskId)}/restrictions`);
    return handleJson(res);
  },

  async revokeRestriction(taskId: string, restrictionId: string): Promise<{ restriction_id: string; active: boolean }> {
    const res = await fetch(
      `${BASE_URL}/tasks/${encodeURIComponent(taskId)}/restrictions/${encodeURIComponent(restrictionId)}/revoke`,
      { method: 'POST' }
    );
    return handleJson(res);
  },

  // Approvals
  async getApprovals(): Promise<HumanApproval[]> {
    const res = await fetch(`${BASE_URL}/approvals`);
    return handleJson(res);
  },

  async decideApproval(approvalId: string, approved: boolean, justification?: string): Promise<JsonObject> {
    const res = await fetch(`${BASE_URL}/approvals/${encodeURIComponent(approvalId)}/resolve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ approval_id: approvalId, approved, justification }),
    });
    return handleJson(res);
  },

  // Connected Tools
  async getTools(): Promise<RegisteredTool[]> {
    const res = await fetch(`${BASE_URL}/tools`);
    return handleJson(res);
  },

  async quarantineTool(toolId: string, reason: string): Promise<JsonObject> {
    const res = await fetch(
      `${BASE_URL}/tools/${encodeURIComponent(toolId)}/quarantine?reason=${encodeURIComponent(reason)}`,
      { method: 'POST' }
    );
    return handleJson(res);
  },

  async releaseTool(toolId: string): Promise<JsonObject> {
    const res = await fetch(`${BASE_URL}/tools/${encodeURIComponent(toolId)}/release`, { method: 'POST' });
    return handleJson(res);
  },

  // Security Activity, SIP Evidence & Audit
  async getActivity(taskId?: string, decision?: string): Promise<SecurityActivityRecord[]> {
    const params = new URLSearchParams();
    if (taskId) params.set('task_id', taskId);
    if (decision) params.set('decision', decision);
    const qs = params.toString() ? `?${params.toString()}` : '';
    const res = await fetch(`${BASE_URL}/activity${qs}`);
    return handleJson(res);
  },

  async getEvidence(taskId?: string): Promise<SIPEvidence[]> {
    const qs = taskId ? `?task_id=${encodeURIComponent(taskId)}` : '';
    const res = await fetch(`${BASE_URL}/evidence${qs}`);
    return handleJson(res);
  },

  async getAuditEvents(): Promise<AuditEvent[]> {
    const res = await fetch(`${BASE_URL}/events?limit=50`);
    return handleJson(res);
  },

  async getRecentWorkspaceEvents(sessionId: string, limit = 25): Promise<BackendSecurityEvent[]> {
    const res = await fetch(
      `${BASE_URL}/workspace/events?session_id=${encodeURIComponent(sessionId)}&limit=${limit}`
    );
    return handleJson(res);
  },

  async getTraces(traceId?: string, limit = 80): Promise<TraceSpanItem[]> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (traceId) params.set('trace_id', traceId);
    const res = await fetch(`${BASE_URL}/traces?${params.toString()}`);
    return handleJson(res);
  },

  async verifyAuditChain(): Promise<AuditVerifyResult> {
    const res = await fetch(`${BASE_URL}/audit/verify`);
    return handleJson(res);
  },

  // Session Control
  async freezeSession(sessionId: string): Promise<JsonObject> {
    const res = await fetch(`${BASE_URL}/session/${encodeURIComponent(sessionId)}/freeze`, { method: 'POST' });
    return handleJson(res);
  },

  async unfreezeSession(sessionId: string): Promise<JsonObject> {
    const res = await fetch(`${BASE_URL}/session/${encodeURIComponent(sessionId)}/unfreeze`, { method: 'POST' });
    return handleJson(res);
  },

  // Isolated Security Testing Lab
  async getLabScenarios(): Promise<LabScenario[]> {
    const res = await fetch(`${BASE_URL}/lab/scenarios`);
    return handleJson(res);
  },

  async runLabScenario(scenarioId: string, includeBaseline = true, provider?: string): Promise<{ runs: LabRun[] }> {
    const res = await fetch(`${BASE_URL}/lab/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        scenario_id: scenarioId,
        include_unprotected_baseline: includeBaseline,
        provider,
      }),
    });
    return handleJson(res);
  },

  async getLabMetrics(): Promise<LabMetrics> {
    const res = await fetch(`${BASE_URL}/lab/metrics`);
    return handleJson(res);
  },
};
