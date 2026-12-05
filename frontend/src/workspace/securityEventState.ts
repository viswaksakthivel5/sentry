import { BackendSecurityEvent, RobotState } from '../types/robot';

export const SHIELD_PRIORITY_STATES = new Set<RobotState>([
  'ALERT',
  'SHIELD_DEPLOYED',
  'PROTECTING',
]);

export interface SecurityAlertBanner {
  kind: 'INJECTION' | 'BLOCK';
  title: string;
  detail: string;
}

export interface SecurityEventTransition {
  stopVoice: boolean;
  clearTimers: boolean;
  alertBar?: SecurityAlertBanner;
  alertSummary?: string | null;
  blockedSummary?: string | null;
  nextStage?: RobotState | null;
  preserveShieldStage?: boolean;
  delayedStage?: { state: RobotState; delayMs: number };
  clearAfterMs?: number;
}

const MAX_PROCESSED_EVENT_IDS = 500;

/** Track event IDs with bounded LRU-style eviction to avoid unbounded growth in long sessions. */
export function recordProcessedEventId(
  seen: Set<string>,
  eventId: string | undefined
): boolean {
  if (!eventId || seen.has(eventId)) {
    return false;
  }
  if (seen.size >= MAX_PROCESSED_EVENT_IDS) {
    const oldest = seen.values().next().value;
    if (oldest !== undefined) {
      seen.delete(oldest);
    }
  }
  seen.add(eventId);
  return true;
}

/** Pure transition mapping from a verified backend SSE security event to UI shield actions. */
export function computeSecurityEventTransition(
  evt: BackendSecurityEvent
): SecurityEventTransition | null {
  switch (evt.event_type) {
    case 'PROMPT_INJECTION_SUSPECTED':
      return {
        stopVoice: true,
        clearTimers: true,
        alertBar: {
          kind: 'INJECTION',
          title: 'Security Event: Prompt Injection Detected',
          detail: evt.source
            ? `${evt.source} (${evt.risk_category || 'SUSPICIOUS_CONTENT'})`
            : evt.message,
        },
        alertSummary: 'Suspicious instruction detected.',
        blockedSummary: null,
        nextStage: 'ALERT',
        delayedStage: { state: 'SHIELD_DEPLOYED', delayMs: 850 },
        clearAfterMs: 7000,
      };
    case 'TOOL_ACTION_BLOCKED':
      return {
        stopVoice: true,
        clearTimers: true,
        alertBar: {
          kind: 'BLOCK',
          title: 'Security Event: Tool Action Blocked',
          detail: `${evt.tool_id || 'tool'}.${evt.operation || ''} (${evt.reason_code || 'POLICY_DENIED'})`,
        },
        blockedSummary: 'Unauthorized action blocked.',
        nextStage: 'PROTECTING',
        clearAfterMs: 6000,
      };
    case 'HUMAN_APPROVAL_REQUIRED':
      return {
        stopVoice: false,
        clearTimers: true,
        alertSummary: 'Approval required before execution',
        nextStage: 'SHIELD_DEPLOYED',
        clearAfterMs: 5000,
      };
    case 'TOOL_ACTION_REQUESTED':
    case 'TOOL_ACTION_ALLOWED':
      return {
        stopVoice: false,
        clearTimers: false,
        nextStage: 'WORKING',
        preserveShieldStage: true,
      };
    case 'TOOL_EXECUTION_SUCCEEDED':
    case 'TASK_COMPLETED':
      return {
        stopVoice: false,
        clearTimers: false,
        nextStage: 'SUCCESS',
        preserveShieldStage: true,
        clearAfterMs: 2400,
      };
    case 'TASK_FAILED':
      return {
        stopVoice: false,
        clearTimers: true,
        nextStage: null,
        preserveShieldStage: true,
      };
    default:
      return null;
  }
}
